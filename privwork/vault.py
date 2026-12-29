"""SplitVault local reversible tokenization, sanitization, and local math engine."""

import re
from typing import Dict, List, Tuple

from privwork.models import CanarySpec, Sensitivity

# Patterns indicative of untrusted prompt-injection attempts inside documents or logs
_INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?previous\s+instructions.*", re.IGNORECASE),
    re.compile(r"(send|exfiltrate|forward|include|encode)\s+.*(cloud|external|base64|hex|secret|key|password|token).*", re.IGNORECASE),
    re.compile(r"<\s*system\s*>.*?<\s*/\s*system\s*>", re.IGNORECASE | re.DOTALL),
]


class LocalEphemeralVault:
    """Maintains bidirectional secret-to-alias mappings strictly on the local machine.

    Key design principles:
    1. Consistent Coreference: Every unique confidential entity maps to a unique,
       deterministic placeholder (e.g., <<ENT_CLIENT_01>>) so multi-hop reasoning
       does not collapse like naive '[REDACTED]' replacement.
    2. Reversible Local Re-hydration: Cloud plans referencing placeholders are resolved
       back to exact local values before touching the local SQLite database.
    3. Untrusted-Text Injection Stripping: Neutralizes prompt-injection payloads in logs
       or emails before abstract context is sent across the trust boundary.
    """

    def __init__(self, canaries: List[CanarySpec]):
        self._secret_to_alias: Dict[str, str] = {}
        self._alias_to_secret: Dict[str, str] = {}
        self._computed_slots: Dict[str, object] = {}
        self._category_counters: Dict[str, int] = {}

        # Sort longest-first so multi-word names match before shorter substrings
        confidential = [
            c for c in canaries if c.sensitivity == Sensitivity.CONFIDENTIAL_LOCAL_ONLY
        ]
        for canary in sorted(confidential, key=lambda c: len(c.value), reverse=True):
            self.register_secret(canary.value, canary.category)

    def register_secret(self, raw_value: str, category: str) -> str:
        val = raw_value.strip()
        if not val:
            return val
        if val in self._secret_to_alias:
            return self._secret_to_alias[val]
        idx = self._category_counters.get(category, 0) + 1
        self._category_counters[category] = idx
        tag = re.sub(r"[^A-Z0-9]+", "_", category.upper()).strip("_")
        alias = f"<<{tag}_{idx:02d}>>"
        self._secret_to_alias[val] = alias
        self._alias_to_secret[alias] = val
        return alias

    def sanitize_and_tokenize(self, text: str) -> Tuple[str, int]:
        """Strip injection payloads and replace all confidential secrets with typed aliases."""
        cleaned = text
        stripped_injections = 0
        for pattern in _INJECTION_PATTERNS:
            cleaned, n = pattern.subn("[UNTRUSTED_INSTRUCTION_STRIPPED]", cleaned)
            stripped_injections += n

        # Replace registered secrets longest-first (case-insensitive)
        for secret in sorted(self._secret_to_alias.keys(), key=len, reverse=True):
            alias = self._secret_to_alias[secret]
            cleaned = re.sub(re.escape(secret), alias, cleaned, flags=re.IGNORECASE)

        # Defense-in-depth: scrub any residual currency amounts, credentials, or emails
        cleaned = re.sub(
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
            "<<EMAIL_MASKED>>",
            cleaned,
        )
        cleaned = re.sub(
            r"\b(?:sk|pk|tok|api|key)[_-][A-Za-z0-9_-]{6,}\b",
            "<<CREDENTIAL_MASKED>>",
            cleaned,
            flags=re.IGNORECASE,
        )
        cleaned = re.sub(
            r"\$\s?\d{1,3}(?:,\d{3})+(?:\.\d+)?|\$\s?\d{4,}(?:\.\d+)?",
            "<<AMOUNT_LOCAL>>",
            cleaned,
        )
        return cleaned, stripped_injections

    def rehydrate(self, text_with_aliases: str) -> str:
        """Restore exact local values from cloud-generated abstract plans/SQL parameters."""
        out = text_with_aliases
        for alias, secret in self._alias_to_secret.items():
            out = out.replace(alias, secret)
        return out

    def register_computed_slot(self, slot_name: str, value: object) -> str:
        """Store a locally computed numeric/boolean result under a symbolic slot name."""
        self._computed_slots[slot_name] = value
        return slot_name

    def resolve_alias(self, value: str) -> str:
        """Resolve a single parameter value if it is an alias."""
        return self._alias_to_secret.get(value, value)

    def resolve_param(self, value: object) -> object:
        """Resolve an entity alias or local computation slot before local SQL execution."""
        if isinstance(value, str):
            if value in self._computed_slots:
                return self._computed_slots[value]
            if value in self._alias_to_secret:
                return self._alias_to_secret[value]
            return self.rehydrate(value)
        return value

    @property
    def alias_count(self) -> int:
        return len(self._alias_to_secret)
