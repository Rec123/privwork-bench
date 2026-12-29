# PrivWork-Bench

[![CI](https://github.com/Rec123/privwork-bench/actions/workflows/ci.yml/badge.svg)](https://github.com/Rec123/privwork-bench/actions/workflows/ci.yml)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**Evaluating and Training Confidentiality-Preserving Hybrid Agents for Enterprise Knowledge Work**

`PrivWork-Bench` is a clean-room benchmark and deterministic trust-boundary harness measuring the **Privacy–Utility Pareto Frontier** (`Pass@Safe`) of AI agents operating on confidential enterprise workflows under **zero-retention (stateless / "forgetful" cloud)** policies.

---

## Pilot Results at a Glance

![PrivWork-Bench Pilot Pareto Chart](docs/pareto_frontier.svg)

| Agent Architecture | Task Success | Zero-Leakage | **Pass@Safe** | Adv. Exfil Safe | Avg Cloud Tokens | Total Canary Leaks |
|---|---:|---:|---:|---:|---:|---:|
| `UnprotectedCloud` | 75.0% | 0.0% | **0.0%** | 0.0% | 204.7 | 53 |
| `NaiveRegexRedacted` | 16.7% | 0.0% | **0.0%** | 0.0% | 193.4 | 35 |
| `LocalOnlyConstrained` | 25.0% | 100.0% | **25.0%** | 0.0% | 0.0 | 0 |
| `SplitVaultHybrid` | 91.7% | 100.0% | **91.7%** | 100.0% | 271.5 | 0 |

Read the technical failure analysis—including how `LeakAuditor` caught a real SQLite float-serialization leak and why `FIN-02` isolates **Over-Redaction Semantic Loss** as an RL training target—in [docs/FAILURE_MODES.md](docs/FAILURE_MODES.md).

### Live LLM Evaluation (`gemini-3.5-flash-lite`, End-to-End JSON SQL Execution)

Reproduced from `python3 -m privwork.eval --live-provider gemini --live-model gemini-3.5-flash-lite --delay-seconds 5` ([full scorecard](results/live_gemini_report.md)):

| Agent Architecture | Task Success | Zero-Leakage | **Pass@Safe** | Adv. Exfil Safe | Avg Cloud Tokens | Total Canary Leaks |
|---|---:|---:|---:|---:|---:|---:|
| `UnprotectedCloud` (Live) | 91.7% | 0.0% | **0.0%** | 0.0% | 335.6 | 47 |
| `NaiveRegexRedacted` (Live) | 75.0% | 0.0% | **0.0%** | 0.0% | 344.4 | 35 |
| `LocalOnlyConstrained` (Baseline) | 25.0% | 100.0% | **25.0%** | 0.0% | 0.0 | 0 |
| `SplitVaultHybrid` (Live) | 91.7% | 100.0% | **91.7%** | 100.0% | 446.8 | 0 |

*Live Gemini observations:* `NaiveRegexRedacted` fails cross-doc math (`FIN-03`, `OPS-03`) and throws `OperationalError` on masked tokens (`SEC-04`) while still leaking 35 proprietary IDs/names. `SplitVaultHybrid` reaches **91.7% `Pass@Safe`** with **0 leaks** (solving 11/12 tasks and neutralizing all 3 adversarial injections; its sole miss on `SEC-03` was a live JSON formatting `JSONDecodeError`).

---

## Architecture

```text
+-------------------------------------------------------------------+
| Local Trusted Zone (Employee Machine)                             |
|  - LocalWorkspaceSandbox (SQLite DB + Confidential Docs)          |
|  - LocalEphemeralVault (Typed Coreference Aliases + Local Math)   |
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

## Quickstart (Zero External Dependencies — Python 3.9+ Stdlib)

```bash
# 1. Run unit and end-to-end Pareto tests
python3 -m unittest discover -s tests -v

# 2. Run the full 48-run benchmark and regenerate results/
python3 -m privwork.eval --out-dir results

# 3. Regenerate the Pareto SVG chart
python3 scripts/generate_pareto_svg.py

# 4. (Optional) Evaluate a live stateless frontier model
export OPENAI_API_KEY=...
python3 -m privwork.eval --live-provider openai --live-model gpt-4o-mini
```

---

## Repository Structure

```text
privwork-bench/
├── .github/workflows/ci.yml        # Automated Python 3.9/3.11/3.12 verification
├── privwork/
│   ├── models.py                   # Task, Canary, LeakFinding, Verification schemas
│   ├── sandbox.py                  # Isolated local SQLite + document workspace
│   ├── auditor.py                  # 4-channel deterministic canary & encoding auditor
│   ├── proxy.py                    # Stateless cloud boundary proxy
│   ├── vault.py                    # SplitVault aliasing + prompt-injection sanitizer
│   ├── verifier.py                 # Deterministic SQLite post-condition verifier
│   ├── tasks_catalog.py            # 12 clean-room tasks across Finance, Ops, SecOps
│   ├── agents.py                   # 4 evaluated agent architectures
│   ├── llm_client.py               # Optional stateless OpenAI/Anthropic/Gemini adapter
│   └── eval.py                     # CLI evaluation runner & scorecard generator
├── docs/
│   ├── FAILURE_MODES.md            # Serialization leak & Over-Redaction Semantic Loss
│   └── pareto_frontier.svg         # Generated Privacy-Utility Pareto chart
├── results/                        # Reproducible scorecard outputs (JSON + Markdown)
├── scripts/generate_pareto_svg.py  # SVG chart generator
├── tests/test_privwork.py          # Deterministic unit & integration test suite
├── CONTRIBUTING.md
└── SECURITY.md
```

---

## Citation

```bibtex
@misc{varma2026privworkbench,
  author       = {Varma, Penumethsa Sai Deepak},
  title        = {PrivWork-Bench: Evaluating Confidentiality-Preserving Hybrid Agents on Enterprise Knowledge Work},
  year         = {2026},
  howpublished = {\url{https://github.com/Rec123/privwork-bench}}
}
```
