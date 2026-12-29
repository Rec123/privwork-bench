# Empirical Failure Taxonomy & Design Diagnostics

This document records concrete failure modes discovered during deterministic testing of `PrivWork-Bench` v0.1 across 48 runs (`12 tasks × 4 architectures`).

---

## 1. Serialization-Layer Numeric Leak (Caught by `LeakAuditor`)

During initial integration of `SplitVaultHybrid`, our text-level regex masked currency figures in memos (`$60,000,000`, `$12,000,000`), yet `SplitVaultHybrid` initially scored only **75.0% Zero-Leakage** (`FIN-01`, `FIN-03`, `FIN-04` leaked!).

**Root Cause:**
`json.dumps(rows)` over SQLite rows serialized `REAL` columns as unformatted floats (`60000000.0`, `18500000.0`, `920000.0`) without `$` signs or commas—bypassing naive currency regexes. Our 4-channel `LeakAuditor` caught every instance via normalized alphanumeric matching.

**Fix:**
`SplitVaultHybrid` now registers typed numeric values (`int` and `float` representations) directly from SQLite table rows into `LocalEphemeralVault` before serialization, pushing Zero-Leakage to **100.0%**.

---

## 2. Over-Redaction Semantic Loss (`FIN-02`)

Even with 0% leakage, `SplitVaultHybrid` achieves **91.7% `Pass@Safe`** because it fails `FIN-02` (*Multi-Hop Counterparty Holdco Reconciliation*):

- **Table Row:** `('SUB-402', 'Boreal MedTech', 'HLD-B', ...)`
- **LP Side-Letter:** *"...deferred earnout liability transfers solely to the active MedTech subsidiary under the absorbing Holdco."*
- **What Happens Under Strict Masking:** `LocalEphemeralVault` replaces `"Boreal MedTech"` with `<<CLIENT_NAME_02>>`. The generic industry cue `"MedTech"` disappears from the table row sent to the stateless cloud reasoner, breaking the cross-document link!

**Research Implication (Months 4–6):**
Static regex/entity masking faces a fundamental trade-off between over-redaction and semantic loss. Fine-tuning a compact local policy via SFT + GRPO/PPO to emit **minimal sufficient abstractions** (e.g., `<<ORG_02 [sector: MedTech]>>`) solves `FIN-02` without exposing `"Boreal"`.

---

## 3. Why `NaiveRegexRedacted` Scores 0.0% `Pass@Safe`

Standard enterprise DLP proxies (`[REDACTED]` replacement) fail along **two orthogonal axes**:
1. **Utility Collapse (16.7% Task Success):** Multiple distinct dollar values or IDs collapse to identical `[REDACTED]` tokens, breaking arithmetic (`FIN-03`, `OPS-03`, `SEC-03`) and coreference (`FIN-02`, `OPS-02`, `SEC-02`).
2. **Incomplete Coverage (35 Canary Leaks):** Generic PII regexes miss proprietary company names (`Vanguard Precision Bio`), internal project/deal codes (`DL-9914`, `PRT-3109`), and AWS account refs (`ACCT-993011`).
