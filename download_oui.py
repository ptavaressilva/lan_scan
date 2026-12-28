#!/usr/bin/env python3
"""Download IEEE MAC assignment registries into a compact local CSV."""

from __future__ import annotations

import csv
import io
import os
import tempfile
import time
from pathlib import Path
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parent
DATA_FILE = ROOT / "data" / "oui.csv"
REGISTRIES = (
    ("MA-L", "https://standards-oui.ieee.org/oui/oui.csv", 6),
    ("MA-M", "https://standards-oui.ieee.org/oui28/mam.csv", 7),
    ("MA-S", "https://standards-oui.ieee.org/oui36/oui36.csv", 9),
)
MAX_DOWNLOAD_SIZE = 25_000_000


def download_registry(
    registry: str, url: str, prefix_length: int
) -> list[tuple[str, str]]:
    started = time.monotonic()
    print(f"[{registry}] Fetching {url}", flush=True)
    request = Request(url, headers={"User-Agent": "LAN-Scan OUI registry updater"})
    try:
        with urlopen(request, timeout=30) as response:
            content = response.read(MAX_DOWNLOAD_SIZE + 1)
    except OSError as error:
        print(f"[{registry}] Download failed: {error}", flush=True)
        raise
    elapsed = time.monotonic() - started
    print(
        f"[{registry}] Received {len(content):,} bytes in {elapsed:.1f}s; "
        "validating CSV...",
        flush=True,
    )
    if len(content) > MAX_DOWNLOAD_SIZE:
        raise RuntimeError(f"Registry response from {url} is too large.")

    reader = csv.DictReader(io.StringIO(content.decode("utf-8-sig")))
    if not {"Assignment", "Organization Name"}.issubset(reader.fieldnames or ()):
        raise RuntimeError(f"Unexpected CSV format from {url}.")

    rows = []
    for row in reader:
        assignment = (row.get("Assignment") or "").strip().upper()
        organization = (row.get("Organization Name") or "").strip()
        if (
            len(assignment) == prefix_length
            and all(character in "0123456789ABCDEF" for character in assignment)
            and organization
        ):
            rows.append((assignment, organization))
    if len(rows) < 100:
        raise RuntimeError(f"Registry response from {url} was incomplete.")
    print(f"[{registry}] Validated {len(rows):,} assignments.", flush=True)
    return rows


def main() -> None:
    started = time.monotonic()
    print("Updating the local IEEE MAC vendor database.", flush=True)
    assignments = {}
    for registry, url, prefix_length in REGISTRIES:
        rows = download_registry(registry, url, prefix_length)
        assignments.update(rows)

    print(
        f"Writing {len(assignments):,} combined assignments to {DATA_FILE}...",
        flush=True,
    )
    DATA_FILE.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="",
            dir=DATA_FILE.parent,
            delete=False,
        ) as temporary_file:
            temporary_path = Path(temporary_file.name)
            writer = csv.writer(temporary_file)
            writer.writerow(("Assignment", "Organization Name"))
            writer.writerows(sorted(assignments.items()))
        os.replace(temporary_path, DATA_FILE)
        os.chmod(DATA_FILE, 0o644)
    finally:
        if temporary_path and temporary_path.exists():
            temporary_path.unlink()

    print(
        f"Done. Saved {len(assignments):,} assignments "
        f"({DATA_FILE.stat().st_size:,} bytes) to {DATA_FILE} "
        f"in {time.monotonic() - started:.1f}s.",
        flush=True,
    )


if __name__ == "__main__":
    main()
