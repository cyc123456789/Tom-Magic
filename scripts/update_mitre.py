#!/usr/bin/env python
"""Fetch latest MITRE ATT&CK + CAR data into data/mitre.db.

Run manually:
    .venv/bin/python scripts/update_mitre.py
    .venv/bin/python scripts/update_mitre.py --domains enterprise ics mobile

Schedule (WSL crontab -e), weekly Monday 03:00:
    0 3 * * 1 cd /home/charles/PY-CTI && .venv/bin/python scripts/update_mitre.py >> data/mitre_update.log 2>&1
"""
import sys
import argparse
from pathlib import Path

# allow running directly without installing the package
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from py_cti.cti.mitre_fetch import update_all  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description="Update MITRE ATT&CK + CAR local DB")
    ap.add_argument(
        "--domains", nargs="+", default=["enterprise"],
        choices=["enterprise", "ics", "mobile"],
        help="ATT&CK domains to fetch (default: enterprise)",
    )
    args = ap.parse_args()

    print(f"[update_mitre] fetching ATT&CK domains={args.domains} + CAR …", flush=True)
    try:
        result = update_all(args.domains)
    except Exception as e:  # noqa: BLE001
        print(f"[update_mitre] FAILED: {e!r}", file=sys.stderr)
        return 1
    print(f"[update_mitre] done: {result['techniques']} techniques, "
          f"{result['car']} CAR analytics  @ {result['updated_at']}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
