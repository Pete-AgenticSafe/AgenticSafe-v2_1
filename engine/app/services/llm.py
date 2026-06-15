"""
LLM service — supports OpenAI and Anthropic models.
"""
from __future__ import annotations

import logging
import os
from typing import List, Dict, Optional

import httpx
from openai import OpenAI

logger = logging.getLogger("agenticsafe.services.llm")

DEFAULT_MODEL = os.environ.get("OPENAI_MODEL", "gpt-5.1")


def get_openai_client() -> OpenAI:
    api_key = os.environ.get("OPENAI_API_KEY", "")
    if not api_key:
        raise ValueError("OPENAI_API_KEY not set")
    return OpenAI(
        api_key=api_key,
        http_client=httpx.Client(
            limits=httpx.Limits(max_connections=10, max_keepalive_connections=10),
            timeout=httpx.Timeout(300.0),
        ),
    )


def _chat_anthropic(messages: List[Dict[str, str]], model: str, max_tokens: int) -> str:
    """Call Anthropic API directly via httpx — no SDK dependency needed."""
    api_key = os.environ.get("ANTHROPIC_API_KEY", "")
    if not api_key:
        raise ValueError("ANTHROPIC_API_KEY not set")

    # Separate system message from user/assistant messages
    system = ""
    filtered = []
    for m in messages:
        if m["role"] == "system":
            system = m["content"]
        else:
            filtered.append(m)

    payload = {
        "model": model,
        "max_tokens": max_tokens,
        "messages": filtered,
    }
    if system:
        payload["system"] = system

    with httpx.Client(timeout=httpx.Timeout(300.0)) as client:
        resp = client.post(
            "https://api.anthropic.com/v1/messages",
            headers={
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            json=payload,
        )
        resp.raise_for_status()
        data = resp.json()
        return (data["content"][0]["text"] or "").strip()


def chat(
    messages: List[Dict[str, str]],
    model: Optional[str] = None,
    max_tokens: int = 8192,
) -> str:
    """Run a chat completion. Returns the response text.
    Automatically routes to Anthropic if model starts with 'claude-'.
    """
    model = model or DEFAULT_MODEL

    if model.startswith("claude-"):
        return _chat_anthropic(messages, model, max_tokens)

    # OpenAI path
    client = get_openai_client()
    try:
        try:
            resp = client.chat.completions.create(
                model=model,
                messages=messages,
                max_completion_tokens=max_tokens,
            )
        except TypeError:
            resp = client.chat.completions.create(
                model=model,
                messages=messages,
                max_tokens=max_tokens,
            )
        return (resp.choices[0].message.content or "").strip()
    except Exception as e:
        logger.error("LLM chat error: %s", e)
        raise


# Keep get_client for any code that references it directly
get_client = get_openai_client
