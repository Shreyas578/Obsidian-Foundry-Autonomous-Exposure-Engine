"""Runtime configuration for Exposure Stage 1."""

from __future__ import annotations

import os
from pathlib import Path


def resolve_db_path() -> str:
    """Resolve SQLite database path from environment or sensible writable default."""
    explicit = os.environ.get("DB_PATH")
    if explicit and explicit.strip():
        return explicit.strip()

    data_dir = os.environ.get("DATA_DIR")
    if data_dir and data_dir.strip():
        return str(Path(data_dir.strip()) / "exposure.db")

    docker_dir = Path("/data")
    if docker_dir.exists() and docker_dir.is_dir() and os.access(docker_dir, os.W_OK):
        return str(docker_dir / "exposure.db")

    local_dir = Path(__file__).resolve().parent.parent / "data"
    return str(local_dir / "exposure.db")


def resolve_port() -> int:
    """Resolve listening HTTP port from PORT environment variable (default 8000)."""
    raw = os.environ.get("PORT", "8000").strip()
    try:
        port = int(raw)
    except ValueError:
        return 8000
    if 1 <= port <= 65535:
        return port
    return 8000
