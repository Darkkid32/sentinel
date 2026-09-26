"""LLM provider seam: env-configured, provider-agnostic HTTP interface.

Configuration (all env-driven, ``SENTINEL_`` prefix via common.config):
- ``SENTINEL_LLM_API_KEY``   — when unset, the LLM path is disabled and the
  rule-based fallback is used. Never logged, never persisted.
- ``SENTINEL_LLM_BASE_URL``  — OpenAI-compatible chat-completions endpoint
  (default ``https://api.openai.com/v1``); any OpenAI-compatible server works.
- ``SENTINEL_LLM_MODEL``     — model name (default ``sentinel-reasoner``).

``complete()`` returns the assistant text or None on ANY failure (missing key,
network error, non-200, bad payload) — the caller always falls back to rules.
"""
from __future__ import annotations

import logging

log = logging.getLogger("sentinel.reasoning.llm")


class LLMProvider:
    def __init__(self, api_key: str = "", base_url: str = "",
                 model: str = "", timeout: float = 30.0) -> None:
        self.api_key = api_key
        self.base_url = (base_url or "https://api.openai.com/v1").rstrip("/")
        self.model = model or "sentinel-reasoner"
        self.timeout = timeout
        # Operator-configured service URL: authorized (scheme + DNS policy,
        # private IPs allowed -- self-hosted gateways are normal) and dialed
        # through the central egress primitive, never raw httpx.
        from common.net import EgressCtx, EgressGuard, pinned_httpx_client
        self._client = pinned_httpx_client(
            EgressCtx(EgressGuard.public_only(allow_private=True), None),
            timeout=timeout)

    @property
    def enabled(self) -> bool:
        return bool(self.api_key)

    def complete(self, system: str, user: str, max_tokens: int = 600) -> str | None:
        """One chat completion; None on any failure (fail soft to rules)."""
        if not self.enabled:
            return None
        try:
            r = self._client.post(
                f"{self.base_url}/chat/completions",
                headers={"Authorization": f"Bearer {self.api_key}"},
                json={"model": self.model, "max_tokens": max_tokens,
                      "temperature": 0.2,
                      "messages": [{"role": "system", "content": system},
                                   {"role": "user", "content": user}]})
            r.raise_for_status()
            text = r.json()["choices"][0]["message"]["content"]
            return text.strip()[:4000] if text else None
        except Exception as exc:
            log.warning("LLM completion failed; falling back to rules: %s", exc)
            return None


def from_settings() -> LLMProvider:
    from common.config import get_settings
    s = get_settings()
    return LLMProvider(api_key=s.llm_api_key, base_url=s.llm_base_url,
                       model=s.llm_model)
