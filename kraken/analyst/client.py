"""Minimal multi-provider chat client for the Analyst.

Standard library only, for the same reason smoke_test.py is: adding a
dependency here would mean a pip install that can fail silently on a bad
connection, and we have already lost an evening to that.

The free tier is rate limited at roughly 40 requests per minute, so a 429 is
an expected outcome rather than an error. It is retried with backoff.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from typing import Callable


API_URL = "https://integrate.api.nvidia.com/v1/chat/completions"

REQUEST_TIMEOUT_SECONDS = 90
MAX_ATTEMPTS = 4
BACKOFF_SECONDS = (2, 6, 15)

GEMINI_HOST = "generativelanguage.googleapis.com"
GEMINI_PATH = "/v1beta/openai/chat/completions"
GEMINI_API_URL = "https://" + GEMINI_HOST + GEMINI_PATH


# Provider settings are stated, never derived. A judge is only as trustworthy
# as the endpoint it speaks to, and a table that computes itself is a table
# nobody can audit.

NIM_EXTRA_BODY = {
    "chat_template_kwargs": {
        "enable_thinking": False
    }
}

PROVIDERS = {
    "nvidia": {
        "url": API_URL,
        "key_env": "NVIDIA_API_KEY",
        "model_env": "NVIDIA_MODEL",
        "extra_body": NIM_EXTRA_BODY,
    },
    "gemini": {
        "url": GEMINI_API_URL,
        "key_env": "GEMINI_API_KEY",
        "model_env": "GEMINI_MODEL",
        "extra_body": {},
    },
}

DEFAULT_PROVIDER = "nvidia"


class ChatError(RuntimeError):
    """Raised when the endpoint cannot be used at all."""


def build_chat_body(
    model: str,
    prompt: str,
    max_tokens: int,
    extra_body: dict,
) -> bytes:
    """Compose an OpenAI-shaped body plus provider-specific fields.

    Gemini's OpenAI-compatible endpoint rejects unknown fields, so the
    NVIDIA-only chat_template_kwargs cannot be sent to it. Each provider
    states its own extras in PROVIDERS rather than this function guessing
    per endpoint.
    """
    body = {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0,
        "max_tokens": max_tokens,
        "stream": False,
    }
    body.update(extra_body)
    return json.dumps(body).encode("utf-8")


def build_body(model: str, prompt: str, max_tokens: int) -> bytes:
    """Build the backwards-compatible NVIDIA NIM request body."""
    return build_chat_body(model, prompt, max_tokens, NIM_EXTRA_BODY)


def read_content(document: dict) -> str:
    choices = document.get("choices") or []
    if not choices:
        raise ChatError("response contained no choices")

    message = choices[0].get("message") or {}
    return (message.get("content") or "").strip()


def chat(
    prompt: str,
    api_key: str,
    model: str,
    provider: str = DEFAULT_PROVIDER,
    max_tokens: int = 256,
    opener: Callable = urllib.request.urlopen,
    sleeper: Callable[[float], None] = time.sleep,
) -> str:
    """Send one prompt and return the reply text.

    opener and sleeper are injectable so the retry path can be tested
    without a network or a real wait.
    """
    settings = PROVIDERS.get(provider)

    if settings is None:
        raise ChatError(f"unknown provider: {provider}")

    request = urllib.request.Request(
        settings["url"],
        data=build_chat_body(
            model,
            prompt,
            max_tokens,
            settings["extra_body"],
        ),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )

    last_error = ""

    for attempt in range(MAX_ATTEMPTS):
        try:
            with opener(
                request,
                timeout=REQUEST_TIMEOUT_SECONDS,
            ) as response:
                return read_content(
                    json.loads(
                        response.read().decode("utf-8")
                    )
                )

        except urllib.error.HTTPError as error:
            body = ""

            try:
                body = error.read().decode(
                    "utf-8",
                    errors="replace",
                )[:200]
            except Exception:  # noqa: BLE001
                pass

            last_error = f"HTTP {error.code} {body}".strip()

            # 429 is the documented free-tier limit and 5xx is transient.
            # Anything else, such as a bad key or model name, will not be
            # fixed by waiting.
            if error.code != 429 and error.code < 500:
                raise ChatError(last_error) from error

        except urllib.error.URLError as error:
            last_error = f"connection failed: {error.reason}"

        except TimeoutError:
            # A read timeout is the most likely transient failure on the
            # free tier. It is not wrapped in URLError, so without this
            # clause it escapes the retry loop.
            last_error = (
                f"timed out after {REQUEST_TIMEOUT_SECONDS}s"
            )

        if attempt < len(BACKOFF_SECONDS):
            sleeper(BACKOFF_SECONDS[attempt])

    raise ChatError(
        f"giving up after {MAX_ATTEMPTS} attempts: {last_error}"
    )


def make_caller(
    api_key: str,
    model: str,
    max_tokens: int = 256,
    opener: Callable = urllib.request.urlopen,
    sleeper: Callable[[float], None] = time.sleep,
    provider: str = DEFAULT_PROVIDER,
) -> Callable[[str], str]:
    """Return the single-argument callable that triage.py expects."""

    def call(prompt: str) -> str:
        return chat(
            prompt,
            api_key=api_key,
            model=model,
            max_tokens=max_tokens,
            opener=opener,
            sleeper=sleeper,
            provider=provider,
        )

    return call