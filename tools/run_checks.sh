#!/usr/bin/env bash
# Host-only check suite (Git Bash, run from repo root)
# Non-mutating (validates committed contract and fixtures)
# Stale artifact caught, not overwritten (regen with build_contract.py)
# Windows entry tools/run_checks.ps1 (no POSIX shell needed)
set -uo pipefail
cd "$(dirname "$0")/.."

fail=0
run() { echo "== $* =="; "$@" || { echo "FAILED: $*"; fail=1; }; echo; }

# Self-test (missing command must fail, as run_checks.ps1 -SelfTest)
if [[ "${1:-}" == "--self-test" ]]; then
  echo "== runner self-test: a missing required command must fail =="
  if opi-nonexistent-command-$$ >/dev/null 2>&1; then
    echo "SELF-TEST FAIL: a missing command was not detected as a failure."
    exit 1
  fi
  echo "SELF-TEST PASS: a missing required command is treated as failure."
  exit 0
fi

# Resolve required executables first (missing tool fails early)
for exe in py; do
  if ! command -v "$exe" >/dev/null 2>&1; then
    echo "MISSING REQUIRED EXECUTABLE: $exe"; fail=1
  fi
done
if [[ $fail -ne 0 ]]; then echo "SUITE FAILED (missing prerequisites)"; exit 1; fi

run py -3 tools/validate_contract.py

if [[ $fail -ne 0 ]]; then echo "SUITE FAILED"; exit 1; fi
echo "SUITE PASSED"
