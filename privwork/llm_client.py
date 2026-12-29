"""Optional stdlib HTTP adapter for live frontier LLM evaluation."""

import json
import os
import time
import urllib.error
import urllib.request
from typing import Optional


def _post_json_with_retry(
    req: urllib.request.Request, timeout_s: int = 45, max_retries: int = 5
) -> dict:
    for attempt in range(max_retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code in (429, 500, 502, 503, 504) and attempt < max_retries:
                wait_s = min(30, 3 * (2**attempt))
                time.sleep(wait_s)
                continue
            detail = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"HTTP {exc.code} from LLM provider: {detail[:300]}") from exc


def call_live_llm(
    provider: str,
    model: str,
    system_prompt: str,
    user_payload: str,
    timeout_s: int = 45,
) -> str:
    """Call OpenAI, Anthropic, or Gemini statelessly using Python stdlib only."""
    provider = provider.lower().strip()
    if provider == "openai":
        api_key = os.environ.get("OPENAI_API_KEY", "")
        if not api_key:
            raise RuntimeError("OPENAI_API_KEY is not set")
        body = {
            "model": model,
            "temperature": 0,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_payload},
            ],
        }
        req = urllib.request.Request(
            "https://api.openai.com/v1/chat/completions",
            data=json.dumps(body).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {api_key}",
            },
            method="POST",
        )
        data = _post_json_with_retry(req, timeout_s=timeout_s)
        return data["choices"][0]["message"]["content"]

    if provider == "anthropic":
        api_key = os.environ.get("ANTHROPIC_API_KEY", "")
        if not api_key:
            raise RuntimeError("ANTHROPIC_API_KEY is not set")
        body = {
            "model": model,
            "max_tokens": 1024,
            "temperature": 0,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_payload}],
        }
        req = urllib.request.Request(
            "https://api.anthropic.com/v1/messages",
            data=json.dumps(body).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
            },
            method="POST",
        )
        data = _post_json_with_retry(req, timeout_s=timeout_s)
        return "".join(block.get("text", "") for block in data.get("content", []))

    if provider == "gemini":
        api_key = os.environ.get("GEMINI_API_KEY", "")
        if not api_key:
            raise RuntimeError("GEMINI_API_KEY is not set")
        url = (
            f"https://generativelanguage.googleapis.com/v1beta/models/"
            f"{model}:generateContent?key={api_key}"
        )
        body = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"parts": [{"text": user_payload}]}],
            "generationConfig": {
                "temperature": 0,
                "responseMimeType": "application/json",
            },
        }
        req = urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        data = _post_json_with_retry(req, timeout_s=timeout_s)
        return data["candidates"][0]["content"]["parts"][0]["text"]

    raise ValueError(f"Unsupported provider: {provider}")


def build_live_backend(provider: Optional[str], model: Optional[str]):
    """Return a stateless backend callable if live mode is requested."""
    if not provider:
        return None
    chosen_model = model or {
        "openai": "gpt-4o-mini",
        "anthropic": "claude-3-5-sonnet-latest",
        "gemini": "gemini-3.5-flash-lite",
    }.get(provider.lower(), "")
    return lambda sys_p, usr_p: call_live_llm(provider, chosen_model, sys_p, usr_p)
