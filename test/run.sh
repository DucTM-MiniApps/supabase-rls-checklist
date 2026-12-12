#!/usr/bin/env bash
# Destructive only to the dedicated, disposable local example stack.
set -euo pipefail
cd "$(dirname "$0")/../example"
root=$(cd .. && pwd -L)
[[ -f supabase/config.jsonc ]] || { echo 'Missing local example config' >&2; exit 1; }
grep -q '"project_id": "rls-checklist-example"' supabase/config.jsonc || exit 1
if [[ -e supabase/.temp/project-ref ]]; then
  echo 'Refusing a linked project; this runner is local-only.' >&2
  exit 1
fi
cli=(npx --yes supabase@3.6.0)
db=supabase_db_rls-checklist-example
work=$(mktemp -d "${TMPDIR:-$HOME}/rls-checklist.XXXXXX")
cleanup() {
  result=$?
  trap - EXIT
  "${cli[@]}" stop --no-backup >"$work/stop.log" 2>&1 || result=1
  if docker ps -a --format '{{.Names}}' | grep -E '_rls-checklist-example$'; then
    echo 'FAIL: example containers remain' >&2
    result=1
  else
    echo 'Cleanup: no example containers remain'
  fi
  rm -rf "$work"
  exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
"${cli[@]}" stop --no-backup >"$work/stop.log" 2>&1
# CLI startup prints local keys. Keep that output private, even on failure.
if ! "${cli[@]}" start >"$work/start.log" 2>&1; then
  echo 'FAIL: local Supabase startup; inspect Docker health locally.' >&2
  exit 1
fi
psql_local() { docker exec -i "$db" psql -X -v ON_ERROR_STOP=1 -U postgres -d postgres "$@"; }
check() {
  # A read-only transaction also catches accidental writes in checks.
  { echo 'BEGIN READ ONLY;'; cat "$1"; echo 'ROLLBACK;'; } | psql_local -qAt -F '|' -f -
}
# Ensure the combined SQL is exactly the standalone SELECTs, with no drift.
python3 "$root/test/check-files.py"
for file in "$root"/checks/*.sql; do
  check "$file" >"$work/$(basename "$file").txt"
  echo "Standalone psql -f: $(basename "$file") OK"
done
diff -u "$root/test/expected-broken.txt" "$work/all.sql.txt"
echo "Broken: $(wc -l < "$work/all.sql.txt") findings match expected-broken.txt (all 8 categories)"
psql_local -q -f - < fixed/20261212000001_fixed.sql
for file in "$root"/checks/*.sql; do
  check "$file" >"$work/fixed.txt"
  [[ ! -s "$work/fixed.txt" ]] || { cat "$work/fixed.txt"; echo "FAIL: $file after repair"; exit 1; }
done
echo 'Fixed: all 9 SQL files return 0 rows'
# Reintroduce each category independently; each regression must make all.sql nonempty.
mutations=0
for mutation in "$root"/test/mutations/*.sql; do
  { echo 'BEGIN;'; cat "$mutation"; cat "$root/checks/all.sql"; echo 'ROLLBACK;'; } |
    psql_local -qAt -F '|' -f - >"$work/mutation.txt"
  expected=$(basename "$mutation" .sql)
  expected=${expected%%--*}
  grep -q "|$expected|" "$work/mutation.txt" || { echo "FAIL: missed $expected"; exit 1; }
  mutations=$((mutations + 1))
  echo "Mutation detected: $(basename "$mutation" .sql)"
done
echo "PASS: broken baseline, clean repairs, standalone read-only queries, $mutations security regressions"
