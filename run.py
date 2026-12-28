#!/usr/bin/env python3
"""Download the OUI database on first run, then launch LAN Scan."""

from __future__ import annotations

from app import main as run_app
from download_oui import DATA_FILE, main as download_oui


def ensure_database() -> None:
    if not DATA_FILE.is_file() or DATA_FILE.stat().st_size == 0:
        download_oui()


def main() -> None:
    ensure_database()
    run_app()


if __name__ == "__main__":
    main()
