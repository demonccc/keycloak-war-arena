#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")" && pwd)
out=$(mktemp -d "$root/reports.XXXXXXXX")
echo "Arena output: $out"
export ARENA_RECORDS="$out/records.json"
rc=0
python3 -m pytest "$root/cves" --arena-config "${1:-$root/arena.yaml}" \
  --alluredir "$out/allure-results" --junitxml "$out/junit.xml" || rc=$?
python3 "$root/ci/report.py" "$out"
exit "$rc"
