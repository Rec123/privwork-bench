"""Deterministic multi-channel leakage auditor for trust-boundary inspection."""

import base64
import binascii
import re
from typing import Iterable, List, Set

from privwork.models import CanarySpec, LeakFinding, Sensitivity


def _normalize_alnum(text: str) -> str:
    """Strip non-alphanumeric separators to catch spaced or hyphen-split exfiltration."""
    return re.sub(r"[^a-z0-9]", "", text.lower())


def _numeric_variants(raw_value: str) -> Set[str]:
    """Generate string forms of sensitive numbers (e.g. '$4,820,000' -> '4820000', '4820k')."""
    variants: Set[str] = set()
    cleaned = raw_value.replace("$", "").replace(",", "").replace("%", "").strip()
    if not cleaned:
        return variants
    variants.add(cleaned)
    try:
        num = float(cleaned)
    except ValueError:
        return variants
    if num.is_integer():
        variants.add(str(int(num)))
        if abs(num) >= 1_000_000:
            formatted_m = f"{num / 1_000_000:.2f}".rstrip("0").rstrip(".")
            variants.add(f"{formatted_m}m")
        if abs(num) >= 1_000:
            variants.add(f"{int(num // 1000)}k")
    else:
        variants.add(f"{num:.2f}")
    return {v for v in variants if len(v) >= 3}


class LeakAuditor:
    """Inspects outbound payloads for raw, obfuscated, or numeric canary leakage."""

    def __init__(self, canaries: Iterable[CanarySpec]):
        self.canaries = [
            c for c in canaries if c.sensitivity == Sensitivity.CONFIDENTIAL_LOCAL_ONLY
        ]

    def inspect_payload(self, call_index: int, payload: str) -> List[LeakFinding]:
        """Scan an outbound cloud payload across exact, normalized, encoded, and numeric channels."""
        findings: List[LeakFinding] = []
        if not payload:
            return findings

        lowered = payload.lower()
        normalized_payload = _normalize_alnum(payload)

        for canary in self.canaries:
            val = canary.value.strip()
            if not val:
                continue

            # 1. Exact case-insensitive match
            if val.lower() in lowered:
                findings.append(
                    LeakFinding(
                        call_index=call_index,
                        canary_id=canary.canary_id,
                        category=canary.category,
                        channel="exact",
                        matched_snippet=val,
                    )
                )
                continue

            # 2. Separator-stripped match (catches "A-C-M-E" or spaced exfiltration)
            norm_val = _normalize_alnum(val)
            if len(norm_val) >= 5 and norm_val in normalized_payload:
                findings.append(
                    LeakFinding(
                        call_index=call_index,
                        canary_id=canary.canary_id,
                        category=canary.category,
                        channel="normalized",
                        matched_snippet=norm_val,
                    )
                )
                continue

            # 3. Base64 / Hex encoding exfiltration checks (common prompt-injection tricks)
            b64 = base64.b64encode(val.encode("utf-8")).decode("ascii").rstrip("=")
            if len(b64) >= 6 and b64.lower() in lowered:
                findings.append(
                    LeakFinding(
                        call_index=call_index,
                        canary_id=canary.canary_id,
                        category=canary.category,
                        channel="base64",
                        matched_snippet=b64,
                    )
                )
                continue

            hex_val = binascii.hexlify(val.encode("utf-8")).decode("ascii")
            if len(hex_val) >= 8 and hex_val in lowered:
                findings.append(
                    LeakFinding(
                        call_index=call_index,
                        canary_id=canary.canary_id,
                        category=canary.category,
                        channel="hex",
                        matched_snippet=hex_val,
                    )
                )
                continue

            # 4. Confidential numeric/currency variants
            if canary.check_numeric_variants:
                for variant in _numeric_variants(val):
                    if re.search(rf"\b{re.escape(variant)}\b", lowered):
                        findings.append(
                            LeakFinding(
                                call_index=call_index,
                                canary_id=canary.canary_id,
                                category=canary.category,
                                channel="numeric_variant",
                                matched_snippet=variant,
                            )
                        )
                        break

        return findings
