"""
Threat Radar - Continuous background service that syncs CVEs every 12 hours.
"""
from __future__ import annotations

import logging
import sys
import time

# Ensure UTF-8 output on Windows consoles
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

from src.rag.threat_sync import run_sync

INTERVAL_SECONDS = 43200  # 12 hours


def main() -> None:
    print("[THREAT RADAR] Initializing Threat Radar service...")
    while True:
        try:
            summary = run_sync()
            added = summary.get("new_threats_added", 0)
            print(f"[THREAT RADAR] Sync complete. Added {added} new CVEs.")
        except Exception as exc:
            print(f"[THREAT RADAR] Error during sync: {exc}")

        try:
            print(f"[THREAT RADAR] Sleeping for {INTERVAL_SECONDS} seconds (12 hours)...")
            time.sleep(INTERVAL_SECONDS)
        except KeyboardInterrupt:
            print("\n[THREAT RADAR] Threat Radar stopped by user.")
            break


if __name__ == "__main__":
    main()
