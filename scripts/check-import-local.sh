#!/usr/bin/env bash
set -eu

repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
logs="$(mktemp -d "${TMPDIR:-/tmp}/f2b-import-check.XXXXXX")"
python="${PYTHON:-python3}"
status=0

printf 'Logs: %s\n' "$logs"
"$python" --version

for suite in external finite persistence; do
    case "$suite" in
        external) pattern='test_external*.py' ;;
        finite) pattern='test_finite*.py' ;;
        persistence) pattern='test_persistence_expiry.py' ;;
    esac
    log="$logs/$suite.log"
    if "$python" -I -B -m unittest discover -s "$repo/releases/v0.34/tests" -p "$pattern" >"$log" 2>&1; then
        if summary="$(awk '/^Ran [1-9][0-9]* tests? in / {print; found=1} END {exit !found}' "$log")"; then
            printf 'PASS %s\n%s\n' "$suite" "$summary"
        else
            status=1
            printf 'FAIL %s (no test count)\n' "$suite"
            tail -n 20 "$log"
        fi
    else
        code=$?
        status=1
        printf 'FAIL %s (exit %s)\n' "$suite" "$code"
        tail -n 20 "$log"
    fi
done

printf '%s\n' 'NOT TESTED: VM, installed services and live firewall'
exit "$status"
