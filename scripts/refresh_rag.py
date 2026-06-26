#!/usr/bin/env python
"""Refresh the Ask-AI vector store (Chroma) with the latest OpenCTI data.

Pulls common CTI topics from OpenCTI, embeds them (bge-m3) and upserts into the
vector store. Safe to run repeatedly — documents are upserted by entity id, so
re-runs refresh existing entries instead of creating duplicates.

Run manually:
    .venv/bin/python scripts/refresh_rag.py
    .venv/bin/python scripts/refresh_rag.py --topics ransomware "supply chain" APT41

Schedule (WSL crontab -e), daily 04:00 Asia/Taipei:
    CRON_TZ=Asia/Taipei
    0 4 * * * cd /home/charles/PY-CTI && .venv/bin/python scripts/refresh_rag.py >> data/rag_refresh.log 2>&1
"""
import sys
import argparse
import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from py_cti.rag.ingester import ingest_cti_query  # noqa: E402

# Default topics that broadly cover a CTI knowledge base
DEFAULT_TOPICS = [
    "malware", "ransomware", "APT", "phishing", "backdoor",
    "credential theft", "supply chain", "espionage",
    "Taiwan", "government", "critical infrastructure",
]


def main() -> int:
    ap = argparse.ArgumentParser(description="Refresh Ask-AI vector store from OpenCTI")
    ap.add_argument("--topics", nargs="+", default=DEFAULT_TOPICS,
                    help="topics/keywords to pull from OpenCTI")
    args = ap.parse_args()

    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    print(f"[refresh_rag] {stamp} — refreshing {len(args.topics)} topics", flush=True)

    total = 0
    for topic in args.topics:
        try:
            n = ingest_cti_query(topic)
            total += n
            print(f"  {topic:24} -> {n} docs", flush=True)
        except Exception as e:  # noqa: BLE001
            print(f"  {topic:24} -> ERROR {e!r}", file=sys.stderr, flush=True)

    print(f"[refresh_rag] done: {total} documents upserted", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
