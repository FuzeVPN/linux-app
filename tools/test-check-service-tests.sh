#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Hide the sysbus suite from go list without touching the working tree.
set -euo pipefail
cd "$(dirname "$0")/.."
bash tools/check-service-tests.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
python3 - "$work/overlay.json" <<'PY'
import json
import sys
from pathlib import Path

tests = Path("daemon/internal/sysbus").resolve().glob("*_test.go")
Path(sys.argv[1]).write_text(json.dumps({"Replace": {str(t): "" for t in tests}}))
PY
if GOFLAGS="-overlay=$work/overlay.json" bash tools/check-service-tests.sh >"$work/out" 2>&1; then
    echo "Missing sysbus tests went undetected" >&2
    exit 1
fi
grep -q '/internal/sysbus$' "$work/out" || { cat "$work/out" >&2; exit 1; }
echo "Service test coverage guard passed"
