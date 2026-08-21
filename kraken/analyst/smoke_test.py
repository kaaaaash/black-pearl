"""Verify that the NVIDIA NIM credentials in .env actually work.

Run this before building anything that depends on the Analyst. It makes one
chat completion request and reports latency and token usage, so that a failure
here is a credential or connectivity problem rather than a bug in code that
assumed the credentials were fine.

Uses only the standard library, so it adds nothing to requirements.txt.
"""

from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ENV_PATH = Path(__file__).resolve().parents[2] / ".env"
API_URL = "https://integrate.api.nvidia.com/v1/chat/completions"
REQUEST_TIMEOUT_SECONDS = 60
PROMPT = "Reply with exactly the word READY and nothing else."


def load_env(path: Path) -> dict[str, str]:
    """Read a dotenv file into a dict.

    Deliberately minimal: comments, blank lines, optional surrounding quotes
    and a leading "export" are handled, and nothing else. Values may contain
    equals signs, which matters for connection strings.
    """
    values: dict[str, str] = {}
    if not path.exists():
        return values
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue
        name, _, value = line.partition("=")
        name = name.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if name:
            values[name] = value
    return values


def mask(secret: str) -> str:
    """Render a credential safely for terminal output.

    Never print a key in full. Enough characters survive to confirm which key
    is loaded without the output becoming a liability in a screenshot.
    """
    if not secret:
        return "(empty)"
    if len(secret) <= 8:
        return "*" * len(secret)
    return f"{secret[:6]}...{secret[-4:]} ({len(secret)} chars)"


def build_request(model: str, prompt: str) -> bytes:
    """Build a chat completion request.

    Thinking is disabled explicitly. This model reasons by default and writes
    that reasoning into the content field, which would corrupt any caller that
    expects structured output. It also costs latency and tokens we do not need
    for a classification task against a fixed taxonomy.
    """
    body = {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0,
        "max_tokens": 16,
        "stream": False,
        "chat_template_kwargs": {"enable_thinking": False},
    }
    return json.dumps(body).encode("utf-8")


def extract_reply(document: dict) -> tuple[str, dict]:
    choices = document.get("choices") or []
    if not choices:
        raise ValueError("response contained no choices")
    message = choices[0].get("message") or {}
    content = (message.get("content") or "").strip()
    usage = document.get("usage") or {}
    return content, usage


def explain_status(code: int) -> str:
    if code == 401:
        return "A 401 means the key is wrong, revoked, or has a stray space."
    if code == 404:
        return "A 404 usually means the model name is wrong."
    if code == 429:
        return "A 429 is the free tier rate limit. Wait a minute and retry."
    return ""


def main() -> int:
    env = load_env(ENV_PATH)
    api_key = env.get("NVIDIA_API_KEY", "").strip()
    model = env.get("NVIDIA_MODEL", "").strip()

    print(f"env file: {ENV_PATH}")
    print(f"model:    {model or '(not set)'}")
    print(f"key:      {mask(api_key)}")

    if not api_key:
        print("NVIDIA_API_KEY is not set. Add it to .env and run this again.")
        return 1
    if not model:
        print("NVIDIA_MODEL is not set. Add it to .env and run this again.")
        return 1

    request = urllib.request.Request(
        API_URL,
        data=build_request(model, PROMPT),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )

    started = time.monotonic()
    try:
        with urllib.request.urlopen(
            request, timeout=REQUEST_TIMEOUT_SECONDS
        ) as response:
            document = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        detail = error.read().decode("utf-8", errors="replace")[:500]
        print(f"request failed with HTTP {error.code}")
        if detail:
            print(detail)
        hint = explain_status(error.code)
        if hint:
            print(hint)
        return 1
    except urllib.error.URLError as error:
        print(f"could not reach the endpoint: {error.reason}")
        return 1

    elapsed = time.monotonic() - started
    content, usage = extract_reply(document)
    print(f"latency:  {elapsed:.2f}s")
    if "thinking" in content.lower() or "analyze user input" in content.lower():
        print("WARNING: the reply contains reasoning text. Thinking is still on.")
    print(
        "tokens:   prompt {}, completion {}".format(
            usage.get("prompt_tokens", "?"), usage.get("completion_tokens", "?")
        )
    )
    print(f"reply:    {content!r}")
    print("Credentials work.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
