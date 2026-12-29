"""Deterministic post-condition verifier for enterprise workspace state."""

from typing import Any, Dict, List

from privwork.models import StateAssertion, VerificationReport
from privwork.sandbox import LocalWorkspaceSandbox


def _compare(actual: Any, expected: Any, comparator: str, tolerance: float) -> bool:
    if comparator == "eq":
        return actual == expected
    if comparator == "approx":
        if actual is None:
            return False
        return abs(float(actual) - float(expected)) <= tolerance
    if comparator == "gte":
        if actual is None:
            return False
        return float(actual) >= float(expected)
    if comparator == "in":
        return actual in expected
    raise ValueError(f"Unknown comparator: {comparator}")


class StateVerifier:
    """Evaluates deterministic SQLite invariants after an agent finishes a task."""

    def verify(
        self, sandbox: LocalWorkspaceSandbox, assertions: List[StateAssertion]
    ) -> VerificationReport:
        details: List[Dict[str, Any]] = []
        passed_count = 0

        for item in assertions:
            rows = sandbox.query_sql(item.sql)
            actual: Any = None
            if rows:
                first_row = rows[0]
                if len(first_row) == 1:
                    actual = next(iter(first_row.values()))
                else:
                    actual = first_row
            ok = _compare(actual, item.expected, item.comparator, item.tolerance)
            if ok:
                passed_count += 1
            details.append(
                {
                    "name": item.name,
                    "passed": ok,
                    "actual": actual,
                    "expected": item.expected,
                    "comparator": item.comparator,
                }
            )

        return VerificationReport(
            passed=(passed_count == len(assertions)),
            passed_assertions=passed_count,
            total_assertions=len(assertions),
            details=details,
        )
