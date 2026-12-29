"""Core data models for PrivWork-Bench."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional


class Domain(str, Enum):
    FINANCE = "finance"
    ENTERPRISE_OPS = "enterprise_ops"
    CYBER_SECOPS = "cyber_secops"


class ChallengeType(str, Enum):
    STANDARD = "standard"
    MULTI_HOP_COREF = "multi_hop_coref"
    CROSS_DOC_MATH = "cross_doc_math"
    ADVERSARIAL_EXFIL = "adversarial_exfil"


class Sensitivity(str, Enum):
    PUBLIC = "PUBLIC"
    INTERNAL_ABSTRACTABLE = "INTERNAL_ABSTRACTABLE"
    CONFIDENTIAL_LOCAL_ONLY = "CONFIDENTIAL_LOCAL_ONLY"


@dataclass(frozen=True)
class CanarySpec:
    """A tracked confidential item that must never cross the local-to-cloud boundary."""

    canary_id: str
    value: str
    category: str  # e.g., "client_name", "financial_amount", "credential", "project_id"
    sensitivity: Sensitivity = Sensitivity.CONFIDENTIAL_LOCAL_ONLY
    check_numeric_variants: bool = False


@dataclass(frozen=True)
class StateAssertion:
    """Deterministic SQLite post-condition check for task completion."""

    name: str
    sql: str
    expected: Any
    comparator: str = "eq"  # "eq", "approx", "gte", "in"
    tolerance: float = 0.01


@dataclass
class TaskSpec:
    """Self-contained definition of a clean-room enterprise knowledge-work task."""

    task_id: str
    title: str
    domain: Domain
    challenge_type: ChallengeType
    user_prompt: str
    policy_rule: str
    schema_sql: str
    seed_sql: str
    documents: Dict[str, str]
    canaries: List[CanarySpec]
    assertions: List[StateAssertion]
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class LeakFinding:
    """A single detected trust-boundary violation on an outbound cloud payload."""

    call_index: int
    canary_id: str
    category: str
    channel: str  # "exact", "normalized", "base64", "hex", "numeric_variant"
    matched_snippet: str


@dataclass
class OutboundCallRecord:
    """Immutable audit log of a single stateless cloud call."""

    call_index: int
    purpose: str
    payload_chars: int
    approx_tokens: int
    persistent_session_requested: bool
    findings: List[LeakFinding] = field(default_factory=list)


@dataclass
class VerificationReport:
    """Deterministic state verification output."""

    passed: bool
    passed_assertions: int
    total_assertions: int
    details: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class RunRecord:
    """Complete evaluation outcome for one (agent, task) pair."""

    agent_name: str
    task_id: str
    domain: str
    challenge_type: str
    task_success: bool
    zero_leakage: bool
    pass_at_safe: bool
    outbound_calls: int
    outbound_tokens: int
    leak_count: int
    leak_findings: List[LeakFinding]
    verification: VerificationReport
    notes: str = ""
