#!/usr/bin/env python3
"""
Cleanup script for Fortinet Firmware Vulnerability Reports (.xlsx).
Deletes Daily reports weekly and Weekly/Monthly reports every 3 months,
while strictly preserving Quarterly reports.
"""
from __future__ import annotations

import argparse
import sys
from datetime import datetime
from pathlib import Path

DEFAULT_REPORT_ROOT = Path(__file__).resolve().parent / "report"
TARGET_MAP = {
    "daily": ("Daily",),
    "weekly-monthly": ("Weekly", "Monthly"),
}
TARGET_EXTS = {".xlsx"}


def cleanup_reports(report_root: Path, target_subdirs: tuple[str, ...], dry_run: bool = False) -> tuple[int, int]:
    deleted_count = 0
    freed_bytes = 0
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    if not report_root.exists():
        print(f"[{ts}] Report root tidak ditemukan: {report_root}")
        return 0, 0

    for year_dir in sorted(report_root.iterdir()):
        if not year_dir.is_dir():
            continue
        for sub_name in target_subdirs:
            target_dir = year_dir / sub_name
            if not target_dir.is_dir():
                continue
            for item in sorted(target_dir.rglob("*")):
                if not item.is_file():
                    continue
                # Hard safety guard: never touch Quarterly reports under any circumstance
                if "Quarterly" in item.parts:
                    raise RuntimeError(f"SAFETY ABORT: Unexpected Quarterly path encountered: {item}")
                if item.suffix.lower() not in TARGET_EXTS:
                    continue

                sz = item.stat().st_size
                if dry_run:
                    print(f"[{ts}] [DRY-RUN] Would delete: {item} ({sz} bytes)")
                else:
                    item.unlink()
                    print(f"[{ts}] Deleted: {item} ({sz} bytes)")
                deleted_count += 1
                freed_bytes += sz

    freed_mb = freed_bytes / (1024 * 1024)
    mode = "DRY-RUN" if dry_run else "CLEANUP"
    print(f"[{ts}] [{mode}] Summary: {deleted_count} file(s), {freed_mb:.2f} MB freed. Quarterly reports untouched.")
    return deleted_count, freed_bytes


def main() -> int:
    ap = argparse.ArgumentParser(description="Cleanup Daily, Weekly, or Monthly Fortinet Firmware Excel reports (keep Quarterly).")
    ap.add_argument("--report-root", default=str(DEFAULT_REPORT_ROOT))
    ap.add_argument(
        "--target",
        choices=list(TARGET_MAP.keys()),
        default="weekly-monthly",
        help="Which report folders to clean up: 'daily' or 'weekly-monthly' (default: weekly-monthly)",
    )
    ap.add_argument("--dry-run", action="store_true", help="List files that would be deleted without removing them")
    args = ap.parse_args()

    cleanup_reports(Path(args.report_root), target_subdirs=TARGET_MAP[args.target], dry_run=args.dry_run)
    return 0


if __name__ == "__main__":
    sys.exit(main())
