"""Version comparison, advisory ranges, SLA deadlines, and risk weight math."""

from __future__ import annotations

from typing import Any

VersionTuple = tuple[int, int, int]


def parse_version(version: str) -> VersionTuple:
    """Parse a validated MAJOR.MINOR.PATCH string into an exact integer tuple."""
    major, minor, patch = version.split(".")
    return (int(major), int(minor), int(patch))


def version_in_range(version: VersionTuple, rng: dict[str, Any]) -> bool:
    """Return True if version falls within [introduced, fixed)."""
    intro = rng["introduced"]
    fixed = rng["fixed"]
    if intro is not None and version < parse_version(intro):
        return False
    if fixed is not None and version >= parse_version(fixed):
        return False
    return True


def version_in_ranges(version: VersionTuple, ranges: list[dict[str, Any]]) -> bool:
    """Return True if version falls within at least one range."""
    for rng in ranges:
        if version_in_range(version, rng):
            return True
    return False


def version_in_parsed_ranges(
    version: VersionTuple,
    parsed_ranges: list[tuple[VersionTuple | None, VersionTuple | None]],
) -> bool:
    """Fast path using pre-parsed version tuples for planner/batch loops."""
    for intro, fixed in parsed_ranges:
        if intro is not None and version < intro:
            continue
        if fixed is not None and version >= fixed:
            continue
        return True
    return False


def parse_ranges(ranges: list[dict[str, Any]]) -> list[tuple[VersionTuple | None, VersionTuple | None]]:
    """Pre-parse advisory ranges into tuple pairs for fast repeated checks."""
    out: list[tuple[VersionTuple | None, VersionTuple | None]] = []
    for rng in ranges:
        intro = parse_version(rng["introduced"]) if rng["introduced"] is not None else None
        fixed = parse_version(rng["fixed"]) if rng["fixed"] is not None else None
        out.append((intro, fixed))
    return out


def sla_days(severity: int) -> int:
    """Return fix-by offset from opened_day for a given advisory severity."""
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def exposure_weight(
    criticality: int,
    severity: int,
    exploited_day: int | None,
    fix_by: int,
    day: int,
) -> int:
    """Compute exact integer exposure weight on day `day`."""
    exp_mult = 10 if (exploited_day is not None and exploited_day <= day) else 1
    overdue_mult = 5 if day > fix_by else 1
    return criticality * severity * exp_mult * overdue_mult


def next_window_gap(windows: list[int], day: int) -> int:
    """Return days until the deployment's next maintenance window (1..7)."""
    win_set = set(windows)
    mod = day % 7
    for step in range(1, 8):
        if (mod + step) % 7 in win_set:
            return step
    return 7
