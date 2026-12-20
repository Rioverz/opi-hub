"""Contract mutation campaign: run tools/source_mutation.py whole and
report its kills
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

from .evaluators import ExecutionResult

ROOT = Path(__file__).resolve().parents[2]


def contract_campaign() -> ExecutionResult:
    """The validator campaign through its own isolated-copy engine"""
    completed = subprocess.run([sys.executable, "tools/source_mutation.py"], cwd=ROOT, text=True,
                               encoding="utf-8", errors="replace", stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, check=False)
    sys.stdout.write(completed.stdout)
    result = ExecutionResult(output=completed.stdout, returncode=completed.returncode)
    match = re.search(r"(?m)^SOURCE MUTATION OK: ([0-9]+) mutants, all killed$", completed.stdout)
    if completed.returncode == 0 and match:
        result.killed = int(match.group(1))
    else:
        result.survived = ["validator campaign failed: see SOURCE MUTATION output"]
    return result


def execute(key: str, context) -> ExecutionResult:  # noqa: ARG001
    if key == "mutation:contract":
        return contract_campaign()
    return ExecutionResult(error=f"no mutation execution named {key!r}")
