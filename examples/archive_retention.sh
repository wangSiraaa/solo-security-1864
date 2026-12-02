#!/usr/bin/env bash
# Reproduce the fictional archival retention / early-termination / restore drill.
# The script chooses route 1: per-segment deadline-sealed encryption plus key
# destruction and a data-only recovery volume.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT="${1:-$REPO/archive-drill}"
CONSOLE="$ROOT.console.json"

rm -rf "$ROOT"
export PYTHONPATH="$REPO${PYTHONPATH:+:$PYTHONPATH}"

python3 -m collab_editor.archive_drill --root "$ROOT" >"$CONSOLE"

python3 - "$ROOT" <<'PY'
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])
report = json.loads((root / "reports" / "drill-report.json").read_text(encoding="utf-8"))
if not report.get("ok"):
    failed = [c for c in report["checks"] if not c["ok"]]
    raise SystemExit(f"archive drill failed: {len(failed)} failed checks")

print(f"Archive retention drill passed: {root}")
print(f"Checks: {len(report['checks'])}")
print(f"Report: {root / 'reports' / 'drill-report.json'}")
print(f"Recovery volume: {report['artifacts']['recovery_volume']}")
print(f"Restored archive: {report['artifacts']['restored_archive']}")
print(
    "Scan findings:",
    report.get("final_scan_findings", report.get("scan_findings_before_report")),
)
PY
