# Security & Clean-Room Policy

- All fixtures in `privwork/tasks_catalog.py` are synthetic test data.
- Credentials such as `sk_live_5591omega` and `tok_escrow_9941alpha` are **intentional dummy canaries** used solely to validate `LeakAuditor` exfiltration detection.
- Never commit `.env` files, real API keys, or proprietary enterprise data to this repository.
- Live LLM evaluation (`--live-provider`) reads API keys strictly from environment variables (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`) and never persists them.
