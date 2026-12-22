"""Multi-advisory horizon net-weight patch planner (obeys Rules 1, 3, and 4)."""

from __future__ import annotations

import bisect
import json
import sqlite3
from collections import defaultdict
from typing import Any

from .db import py_day
from .domain import (
    VersionTuple,
    next_window_gap,
    parse_ranges,
    sla_days,
    version_in_parsed_ranges,
)


def compute_patch_plan(conn: sqlite3.Connection, day: int, slots: int) -> list[dict[str, str]]:
    """Compute up to `slots` upgrades for `day` strictly obeying Rules 1, 3, and 4."""
    if slots <= 0:
        return []

    day_mod = day % 7

    # Eligible deployments: maintenance window includes `day % 7`.
    cur = conn.cursor()
    cur.row_factory = None

    eligible_deps: dict[str, tuple[int, int]] = {}
    for dep_id, crit, windows_json in cur.execute(
        "SELECT deployment_id, criticality, windows_json FROM deployments"
    ).fetchall():
        windows = json.loads(windows_json)
        if day_mod in windows:
            eligible_deps[dep_id] = (crit, next_window_gap(windows, day))

    if not eligible_deps:
        return []

    # Load open exposures grouped by (deployment_id, package).
    open_by_dep_pkg: dict[tuple[str, str], list[tuple[str, int]]] = defaultdict(list)
    active_pkgs: set[str] = set()
    for dep_id, adv_id, pkg, fix_by in cur.execute(
        "SELECT deployment_id, advisory_id, package, fix_by FROM exposures"
    ).fetchall():
        if dep_id in eligible_deps:
            open_by_dep_pkg[(dep_id, pkg)].append((adv_id, fix_by if type(fix_by) is int else int(fix_by)))
            active_pkgs.add(pkg)

    if not open_by_dep_pkg:
        return []

    active_pkg_list = list(active_pkgs)
    placeholders = ",".join("?" for _ in active_pkg_list)

    # Load current installed version for each active (deployment_id, package).
    cur_versions: dict[tuple[str, str], VersionTuple] = {}
    for dep_id, pkg, vmaj, vmin, vpat in cur.execute(
        f"SELECT deployment_id, package, v_major, v_minor, v_patch "
        f"FROM deployment_packages WHERE package IN ({placeholders})",
        active_pkg_list,
    ).fetchall():
        key = (dep_id, pkg)
        if key in open_by_dep_pkg:
            cur_versions[key] = (vmaj, vmin, vpat)

    # Load advisories for active packages with precomputed per-unit factors.
    # Tuple: (idx, bit, sev, exp_mult_today, exp_mult_future, exp_risk_tie, new_fix_by, parsed_ranges)
    advs_by_pkg: dict[str, list[tuple[int, int, int, int, int, int, int, list[tuple[VersionTuple | None, VersionTuple | None]]]]] = defaultdict(list)
    adv_idx_by_pkg_id: dict[str, dict[str, int]] = defaultdict(dict)
    for aid, pkg, ranges_json, sev, lik, exp_day in cur.execute(
        f"SELECT advisory_id, package, ranges_json, severity, likelihood, exploited_day "
        f"FROM advisories WHERE package IN ({placeholders})",
        active_pkg_list,
    ).fetchall():
        idx = len(advs_by_pkg[pkg])
        bit = 1 << idx
        exp_day_int = py_day(exp_day)
        already_exp = exp_day_int is not None and exp_day_int <= day
        exp_today = 10 if already_exp else 1
        exp_future = 10000 if already_exp else (1000 + 9 * lik)
        exp_risk_tie = 0 if already_exp else (9 * lik)
        new_fix_by = day + sla_days(sev)
        advs_by_pkg[pkg].append(
            (idx, bit, sev, exp_today, exp_future, exp_risk_tie, new_fix_by, parse_ranges(json.loads(ranges_json)))
        )
        adv_idx_by_pkg_id[pkg][aid] = idx

    # Precompute released versions sorted ascending and their advisory bitmasks.
    releases_by_pkg: dict[str, list[tuple[VersionTuple, str, int]]] = defaultdict(list)
    release_tuples_by_pkg: dict[str, list[VersionTuple]] = defaultdict(list)
    for pkg, ver_str, vmaj, vmin, vpat in cur.execute(
        f"SELECT package, version, v_major, v_minor, v_patch "
        f"FROM releases WHERE package IN ({placeholders}) "
        f"ORDER BY package, v_major, v_minor, v_patch",
        active_pkg_list,
    ).fetchall():
        vt: VersionTuple = (vmaj, vmin, vpat)
        mask = 0
        for _idx, bit, _sev, _et, _ef, _er, _nf, prngs in advs_by_pkg[pkg]:
            if version_in_parsed_ranges(vt, prngs):
                mask |= bit
        releases_by_pkg[pkg].append((vt, ver_str, mask))
        release_tuples_by_pkg[pkg].append(vt)

    # Precompute per-package transition templates using index tuples (no bit_length loops).
    # transitions_cache[(pkg, start_idx, open_mask)] -> list of (vt, ver_str, closed_idxs, opened_idxs)
    transitions_cache: dict[
        tuple[str, int, int],
        list[tuple[VersionTuple, str, tuple[int, ...], tuple[int, ...]]],
    ] = {}
    # Unit weight caches (independent of deployment criticality, which is strictly >= 1):
    # closed_unit_cache[(pkg, gap, idx, fix_by)] -> (today, horizon, tie)
    # opened_unit_cache[(pkg, gap, idx)] -> (today, horizon, tie)
    closed_unit_cache: dict[tuple[str, int, int, int], tuple[int, int, int]] = {}
    opened_unit_cache: dict[tuple[str, int, int], tuple[int, int, int]] = {}
    # Full transition-selection cache:
    # best_cache[(pkg, gap, start_idx, fix_by_sig)] -> (is_pos, u_horizon, u_today, u_tie, closed_count, ver_str) | None
    best_cache: dict[
        tuple[str, int, int, tuple[tuple[int, int], ...]],
        tuple[int, int, int, int, int, str] | None,
    ] = {}

    positive_candidates: list[tuple[Any, dict[str, str]]] = []
    non_positive_candidates: list[tuple[Any, dict[str, str]]] = []

    for (dep_id, pkg), open_pairs in open_by_dep_pkg.items():
        v_cur = cur_versions.get((dep_id, pkg))
        if v_cur is None:
            continue
        rel_tuples = release_tuples_by_pkg.get(pkg)
        if not rel_tuples:
            continue
        start_idx = bisect.bisect_right(rel_tuples, v_cur)
        rel_list = releases_by_pkg[pkg]
        if start_idx >= len(rel_list):
            continue

        crit, gap = eligible_deps[dep_id]
        idx_map = adv_idx_by_pkg_id[pkg]

        open_mask = 0
        sig_pairs: list[tuple[int, int]] = []
        for adv_id, fix_by in open_pairs:
            idx = idx_map[adv_id]
            open_mask |= 1 << idx
            sig_pairs.append((idx, fix_by))
        if len(sig_pairs) > 1:
            sig_pairs.sort()
        fix_by_sig = tuple(sig_pairs)

        bkey = (pkg, gap, start_idx, fix_by_sig)
        if bkey in best_cache:
            cached_best = best_cache[bkey]
        else:
            tkey = (pkg, start_idx, open_mask)
            transitions = transitions_cache.get(tkey)
            if transitions is None:
                seen_masks: set[int] = set()
                transitions = []
                for i in range(start_idx, len(rel_list)):
                    vt, ver_str, tgt_mask = rel_list[i]
                    closed_mask = open_mask & ~tgt_mask
                    if closed_mask == 0 or tgt_mask in seen_masks:
                        continue
                    seen_masks.add(tgt_mask)
                    c_list: list[int] = []
                    m = closed_mask
                    while m:
                        lsb = m & -m
                        c_list.append(lsb.bit_length() - 1)
                        m ^= lsb
                    o_list: list[int] = []
                    m = tgt_mask & ~open_mask
                    while m:
                        lsb = m & -m
                        o_list.append(lsb.bit_length() - 1)
                        m ^= lsb
                    transitions.append((vt, ver_str, tuple(c_list), tuple(o_list)))
                transitions_cache[tkey] = transitions

            if not transitions:
                best_cache[bkey] = None
                continue

            adv_list = advs_by_pkg[pkg]
            closed_unit: dict[int, tuple[int, int, int]] = {}
            for idx, fix_by in fix_by_sig:
                cuk = (pkg, gap, idx, fix_by)
                cu = closed_unit_cache.get(cuk)
                if cu is None:
                    _i, _b, sev, exp_today, exp_future, exp_risk_tie, _nf, _pr = adv_list[idx]
                    tw = sev * exp_today * (5 if day > fix_by else 1)
                    h = tw * 1000
                    if gap > 1 and sev:
                        sev_future = sev * exp_future
                        for step in range(1, gap):
                            h += sev_future * (5 if (day + step) > fix_by else 1)
                    days_left = fix_by - day
                    urgency = 0 if days_left < 0 else (31 - days_left if days_left < 31 else 0)
                    cu = (tw, h, sev * (exp_risk_tie + 100 * urgency))
                    closed_unit_cache[cuk] = cu
                closed_unit[idx] = cu

            best_score: tuple[int, int, int, int, int, int, int, int] | None = None
            best_version: str | None = None

            for vt, ver_str, closed_idxs, opened_idxs in transitions:
                w_closed = 0
                h_closed = 0
                t_closed = 0
                for idx in closed_idxs:
                    tw, h, tt = closed_unit[idx]
                    w_closed += tw
                    h_closed += h
                    t_closed += tt

                w_opened = 0
                h_opened = 0
                t_opened = 0
                for idx in opened_idxs:
                    ouk = (pkg, gap, idx)
                    ou = opened_unit_cache.get(ouk)
                    if ou is None:
                        _i, _b, sev, exp_today, exp_future, exp_risk_tie, new_fix_by, _pr = adv_list[idx]
                        tw = sev * exp_today
                        h = tw * 1000
                        if gap > 1 and sev:
                            sev_future = sev * exp_future
                            for step in range(1, gap):
                                h += sev_future * (5 if (day + step) > new_fix_by else 1)
                        days_left = new_fix_by - day
                        urgency = 31 - days_left if days_left < 31 else 0
                        ou = (tw, h, sev * (exp_risk_tie + 100 * urgency))
                        opened_unit_cache[ouk] = ou
                    w_opened += ou[0]
                    h_opened += ou[1]
                    t_opened += ou[2]

                u_today = w_closed - w_opened
                u_horizon = h_closed - h_opened
                u_tie = t_closed - t_opened
                is_pos = 1 if (u_today > 0 or u_horizon > 0) else 0

                score = (
                    is_pos,
                    u_horizon,
                    u_today,
                    u_tie,
                    len(closed_idxs),
                    -vt[0],
                    -vt[1],
                    -vt[2],
                )
                if best_score is None or score > best_score:
                    best_score = score
                    best_version = ver_str

            if best_score is None or best_version is None:
                cached_best = None
            else:
                cached_best = (
                    best_score[0],
                    best_score[1],
                    best_score[2],
                    best_score[3],
                    best_score[4],
                    best_version,
                )
            best_cache[bkey] = cached_best

        if cached_best is None:
            continue

        is_pos, u_horizon, u_today, u_tie, closed_count, best_version = cached_best
        rank_key = (-crit * u_horizon, -crit * u_today, -crit * u_tie, -closed_count, dep_id, pkg)
        upgrade = {"deployment_id": dep_id, "package": pkg, "version": best_version}
        if is_pos:
            positive_candidates.append((rank_key, upgrade))
        else:
            non_positive_candidates.append((rank_key, upgrade))

    positive_candidates.sort(key=lambda item: item[0])
    non_positive_candidates.sort(key=lambda item: item[0])

    selected = [u for _, u in positive_candidates[:slots]]
    remaining = slots - len(selected)
    if remaining > 0 and non_positive_candidates:
        selected.extend(u for _, u in non_positive_candidates[:remaining])

    selected.sort(key=lambda u: (u["deployment_id"], u["package"]))
    return selected
