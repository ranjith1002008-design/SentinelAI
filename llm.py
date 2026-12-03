"""Optional LLM backends (OpenAI / Ollama). Every failure degrades to ``None``.

Security notes: the API key is only handed to the OpenAI SDK client, never logged;
exceptions are logged by type only; Ollama requests do not follow redirects;
output is cleaned, redacted and length-limited.
"""
from __future__ import annotations

import logging
from typing import TYPE_CHECKING

import requests

from utils.security import clean_llm_output

if TYPE_CHECKING:
    from config import Config

logger = logging.getLogger("sentinel.llm")


def _ollama(prompt: str, system: str, config: "Config") -> str | None:
    try:
        response = requests.post(
            f"{config.ollama_host}/api/generate",
            json={"model": config.ollama_model, "prompt": prompt, "system": system, "stream": False},
            timeout=config.llm_timeout,
            allow_redirects=False,
        )
        response.raise_for_status()
        return str(response.json()["response"]).strip() or None
    except (requests.RequestException, ValueError, KeyError) as exc:
        logger.warning("Ollama request failed (%s)", type(exc).__name__)
        return None


def _openai(prompt: str, system: str, config: "Config") -> str | None:
    try:
        from openai import OpenAI  # imported lazily: the SDK is optional

        client = OpenAI(api_key=config.openai_api_key, timeout=config.llm_timeout)
        completion = client.chat.completions.create(
            model=config.openai_model,
            messages=[{"role": "system", "content": system}, {"role": "user", "content": prompt}],
            max_tokens=250,
        )
        content = completion.choices[0].message.content
        return content.strip() if content else None
    except Exception as exc:  # noqa: BLE001 - SDK raises many error types; all are non-fatal here
        logger.warning("OpenAI request failed (%s)", type(exc).__name__)
        return None


def generate(prompt: str, config: "Config", system: str = "You are a helpful assistant.") -> str | None:
    """Return sanitised generated text, or None when offline or the backend fails."""
    mode = config.effective_mode
    if mode == "ollama":
        text = _ollama(prompt, system, config)
    elif mode == "openai":
        text = _openai(prompt, system, config)
    else:
        return None
    return clean_llm_output(text) or None if text else None
