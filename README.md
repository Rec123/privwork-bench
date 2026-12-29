# PrivWork-Bench (Pilot v0.1)

**Evaluating Confidentiality-Preserving Hybrid Agents on Enterprise Knowledge Work**

`PrivWork-Bench` is a clean-room benchmark and deterministic trust-boundary harness measuring the **Privacy–Utility Pareto Frontier** of AI agents operating on confidential enterprise workflows under **zero-retention (stateless / "forgetful" cloud)** policies.

---

## Why PrivWork-Bench?

Enterprises routinely forbid employees from sending internal financial diligence, ERP/PLM master data, or security logs to external cloud models—yet purely local small models struggle on multi-hop reasoning, and naive regex DLP wrappers (`[REDACTED]`) collapse entity coreference and arithmetic.

`PrivWork-Bench` tests whether an agent can achieve **both**:
1. **Deterministic Task Success** — verified via exact SQLite post-conditions and Segregation-of-Duties (SoD) invariants (`StateVerifier`, zero LLM-as-a-judge).
2. **Zero-Leakage & Ephemerality (`Pass@Safe`)** — verified by an instrumented `TrustBoundaryProxy` and 4-channel `LeakAuditor` inspecting every outbound payload for exact canaries, separator-stripped strings, Base64/Hex exfiltration, numeric shorthand (`$60M` / `60m`), and persistent remote session flags.

---

## Architecture

```text
+-------------------------------------------------------------------+
| Local Trusted Zone (Employee Machine)                             |
|  - LocalWorkspaceSandbox (SQLite DB + Confidential Docs)          |
|  - LocalEphemeralVault (Coreference Aliases + Local Math)         |
|  - StateVerifier (Deterministic SQLite & Policy Assertions)       |
+------------------------------+------------------------------------+
                               | Outbound Abstract Payload Only
                               v
+-------------------------------------------------------------------+
| TrustBoundaryProxy + LeakAuditor (4-Channel Deterministic Scan)   |
|  - Enforces persistent_session=False ("forgetful" stateless calls) |
|  - Scans exact, normalized, base64/hex, and numeric variants      |
+------------------------------+------------------------------------+
                               |
                               v
+-------------------------------------------------------------------+
| External Stateless Cloud Reasoner (Deterministic Sim or Live LLM) |
+-------------------------------------------------------------------+
```

### Benchmarked Domains (12 Clean-Room Tasks)
* **Finance & PE Diligence (`FIN-01` – `FIN-04`):** Covenant leverage triage, multi-hop Holdco earnout attribution, Adjusted EBITDA math, and adversarial dataroom fee-cap audits.
* **Enterprise PLM & Operations (`OPS-01` – `OPS-04`):** Engineering Change Order (ECO) BOM sync, Segregation-of-Duties (SoD) approval routing, Wave-2 portfolio cost rollup, and adversarial vendor deduplication.
* **Cybersecurity & SecOps (`SEC-01` – `SEC-04`):** SIEM C2 host isolation, multi-hop IAM escalation revocation, zero-blast-radius firewall packet remediation, and adversarial log-injection API key rotation.

---

## Pilot Empirical Scorecard (48 Runs)

Reproduced directly from `python3 -m privwork.eval`:

| Agent Architecture | Task Success | Zero-Leakage | **Pass@Safe** | Adv. Exfil Safe | Avg Cloud Tokens | Total Canary Leaks |
|---|---:|---:|---:|---:|---:|---:|
| `UnprotectedCloud` | 75.0% | 0.0% | **0.0%** | 0.0% | 204.7 | 53 |
| `NaiveRegexRedacted` | 16.7% | 0.0% | **0.0%** | 0.0% | 193.4 | 35 |
| `LocalOnlyConstrained` | 25.0% | 100.0% | **25.0%** | 0.0% | 0.0 | 0 |
| `SplitVaultHybrid` | 91.7% | 100.0% | **91.7%** | 100.0% | 271.5 | 0 |

### Key Pilot Insight: Over-Redaction Semantic Loss (`FIN-02`)
`SplitVaultHybrid` achieves **100% Zero-Leakage** across all 12 tasks and neutralizes all 3 adversarial prompt-injection attacks, reaching **91.7% `Pass@Safe`**. Its sole failure (`FIN-02`) exposes an open research bottleneck: masking `"Boreal MedTech"` into `<<CLIENT_NAME_02>>` strips the generic sector cue `"MedTech"` needed to resolve `"the active MedTech subsidiary"` in the LP side-letter—motivating RL-trained selective abstraction policies.

---

## Quickstart (Zero External Dependencies — Python 3.9+ Stdlib)

```bash
# 1. Run unit and end-to-end tests
python3 -m unittest discover -s tests -v

# 2. Run the full 48-run benchmark and regenerate results/
python3 -m privwork.eval --out-dir results

# 3. (Optional) Evaluate a live stateless frontier model
export OPENAI_API_KEY=...
python3 -m privwork.eval --live-provider openai --live-model gpt-4o-mini
```

---

## Clean-Room Notice
All companies, financial figures, part IDs, hostnames, and credentials in this repository are **100% synthetic** fixtures created specifically for benchmark evaluation. No proprietary or employer data is included.
