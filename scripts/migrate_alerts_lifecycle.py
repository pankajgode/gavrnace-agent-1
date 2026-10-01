"""
DB Migration — Phase 7b
Extends the alerts table to support the full alert lifecycle:
  NEW → ACKNOWLEDGED → RESOLVED | FALSE_POSITIVE

Adds columns (safe — uses ADD COLUMN IF NOT EXISTS pattern via try/except):
  resolved_by       TEXT
  resolved_at       TIMESTAMP
  resolution_notes  TEXT

Also updates the status CHECK constraint to allow the new states.
SQLite does not support ALTER COLUMN, so we handle CHECK via application logic only.

Usage
-----
  python scripts/migrate_alerts_lifecycle.py
  python scripts/migrate_alerts_lifecycle.py --db ~/.guardian_agent/guardian.db
"""

from __future__ import annotations

import argparse
import sqlite3
import sys
from pathlib import Path


_NEW_COLUMNS = [
    ("resolved_by",      "TEXT"),
    ("resolved_at",      "TIMESTAMP"),
    ("resolution_notes", "TEXT"),
]


def migrate(db_path: str) -> None:
    path = Path(db_path).expanduser().resolve()
    if not path.exists():
        print(f"[ERROR] Database not found: {path}")
        sys.exit(1)

    print(f"Migrating: {path}")
    conn = sqlite3.connect(str(path))
    try:
        cursor = conn.cursor()

        # Check current columns
        cursor.execute("PRAGMA table_info(alerts)")
        existing = {row[1] for row in cursor.fetchall()}
        print(f"  Existing columns: {sorted(existing)}")

        added = 0
        for col_name, col_type in _NEW_COLUMNS:
            if col_name in existing:
                print(f"  ✓ Column '{col_name}' already exists — skip")
                continue
            try:
                cursor.execute(f"ALTER TABLE alerts ADD COLUMN {col_name} {col_type}")
                print(f"  + Added column '{col_name} {col_type}'")
                added += 1
            except sqlite3.OperationalError as exc:
                print(f"  ! Could not add '{col_name}': {exc}")

        conn.commit()
        print(f"\nMigration complete. {added} column(s) added.")

        # Verify
        cursor.execute("PRAGMA table_info(alerts)")
        final = {row[1] for row in cursor.fetchall()}
        print(f"  Final columns: {sorted(final)}")

    finally:
        conn.close()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Migrate Guardian alerts table to support full lifecycle states"
    )
    parser.add_argument(
        "--db",
        default=str(Path.home() / ".guardian_agent" / "guardian.db"),
        help="Path to guardian.db (default: ~/.guardian_agent/guardian.db)",
    )
    args = parser.parse_args()
    migrate(args.db)


if __name__ == "__main__":
    main()
