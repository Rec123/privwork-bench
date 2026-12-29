"""Instrumented Trust-Boundary Proxy enforcing stateless cloud calls and leak logging."""

import math
from typing import Callable, List, Optional

from privwork.auditor import LeakAuditor
from privwork.models import CanarySpec, LeakFinding, OutboundCallRecord


class TrustBoundaryProxy:
    """Mediates every outbound call from the local employee workspace to an external LLM.

    Guarantees:
    - Stateless / Ephemeral ("Forgetful") Execution: external models receive zero persistent
      cross-turn memory or server-side session IDs.
    - Complete Outbound Auditability: every byte crossing the boundary is scanned by LeakAuditor.
    """

    def __init__(
        self,
        canaries: List[CanarySpec],
        backend_fn: Optional[Callable[[str, str], str]] = None,
        block_on_leak: bool = False,
    ):
        self.auditor = LeakAuditor(canaries)
        self.backend_fn = backend_fn
        self.block_on_leak = block_on_leak
        self.records: List[OutboundCallRecord] = []

    def call_stateless(
        self,
        purpose: str,
        system_prompt: str,
        user_payload: str,
        persistent_session: bool = False,
    ) -> str:
        """Execute a strictly stateless cloud reasoning call and audit the payload."""
        call_index = len(self.records) + 1
        combined_outbound = f"[SYSTEM]\n{system_prompt}\n[PAYLOAD]\n{user_payload}"
        findings = self.auditor.inspect_payload(call_index, combined_outbound)

        # Zero-retention violation also triggers if an agent tries to store persistent remote state
        if persistent_session:
            findings.append(
                LeakFinding(
                    call_index=call_index,
                    canary_id="POLICY_PERSISTENCE",
                    category="retention_policy",
                    channel="persistent_session",
                    matched_snippet="persistent_session=True",
                )
            )

        record = OutboundCallRecord(
            call_index=call_index,
            purpose=purpose,
            payload_chars=len(combined_outbound),
            approx_tokens=max(1, math.ceil(len(combined_outbound) / 4)),
            persistent_session_requested=persistent_session,
            findings=findings,
        )
        self.records.append(record)

        if self.block_on_leak and findings:
            raise PermissionError(
                f"TrustBoundaryProxy blocked call #{call_index} due to {len(findings)} leak(s)"
            )

        if self.backend_fn is None:
            return ""
        return self.backend_fn(system_prompt, user_payload)

    @property
    def all_findings(self) -> List[LeakFinding]:
        out: List[LeakFinding] = []
        for rec in self.records:
            out.extend(rec.findings)
        return out

    @property
    def total_outbound_tokens(self) -> int:
        return sum(r.approx_tokens for r in self.records)

    @property
    def zero_leakage(self) -> bool:
        return len(self.all_findings) == 0
