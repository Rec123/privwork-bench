# Contributing Clean-Room Tasks & Verifiers

`PrivWork-Bench` enforces strict clean-room standards so the benchmark remains reproducible, leak-free, and resistant to reward hacking.

## Task Authoring Checklist

1. **100% Synthetic Fixtures:** Never use real client names, employer schemas, credentials, or production logs.
2. **Deterministic `StateVerifier` Only:** Every task must verify completion via exact SQLite post-conditions or policy invariants (e.g., Segregation of Duties)—no LLM-as-a-judge.
3. **Explicit Canary Manifest:** Tag all confidential names, internal IDs, credentials, and sensitive financial/telemetry figures (`check_numeric_variants=True` for numbers).
4. **Verify Before PR:**
   ```bash
   python3 -m unittest discover -s tests -v
   python3 -m privwork.eval --out-dir results
   ```
