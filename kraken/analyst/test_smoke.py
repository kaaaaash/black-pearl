"""Tests for the pure functions in smoke_test.py. No network required."""

import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from smoke_test import build_request, extract_reply, explain_status, load_env, mask

checks = 0


def check(condition, label):
    global checks
    checks += 1
    if not condition:
        raise AssertionError(label)


# A real temporary directory, wherever this machine keeps them. An earlier
# version hardcoded a sandbox path, so these tests could only ever pass on
# the machine that wrote them.
tmp = Path(tempfile.mkdtemp(prefix="analyst-tests-"))
tmp.mkdir(parents=True, exist_ok=True)

# The real template, comments and all.
sample = tmp / "sample.env"
sample.write_text(
    "# Copy to .env and fill in the values. Never commit the real .env.\n"
    "\n"
    "# NVIDIA NIM, used by the Analyst for finding triage.\n"
    "NVIDIA_MODEL=nvidia/nemotron-3.5-lightning-30b-a3b\n"
    "NVIDIA_API_KEY=nvapi-abcdefghijklmnopqrstuvwxyz123456\n"
    "\n"
    "SLACK_WEBHOOK_URL=\n"
    "DATABASE_URL=postgresql://user:pass@localhost:5432/black_pearl\n"
    "AWS_REGION=ap-south-1\n",
    encoding="utf-8",
)
env = load_env(sample)

check(env["NVIDIA_MODEL"] == "nvidia/nemotron-3.5-lightning-30b-a3b", "model parsed")
check(env["NVIDIA_API_KEY"].startswith("nvapi-"), "key parsed")
check(env["SLACK_WEBHOOK_URL"] == "", "empty value is empty string, not missing")
check("# Copy to .env" not in env, "comments are not keys")
check(len(env) == 5, f"expected 5 keys, got {len(env)}")

# A connection string contains characters that a naive split would mangle.
check(
    env["DATABASE_URL"] == "postgresql://user:pass@localhost:5432/black_pearl",
    "value containing colons and slashes survives",
)

# Values may legitimately contain an equals sign.
eq = tmp / "eq.env"
eq.write_text("TOKEN=abc=def==\n", encoding="utf-8")
check(load_env(eq)["TOKEN"] == "abc=def==", "only the first equals splits")

# Quoting and export prefixes.
quoted = tmp / "quoted.env"
quoted.write_text(
    'A="quoted"\n'
    "B='single'\n"
    "export C=exported\n"
    "D=  spaced  \n"
    "NOT_A_PAIR\n",
    encoding="utf-8",
)
q = load_env(quoted)
check(q["A"] == "quoted", "double quotes stripped")
check(q["B"] == "single", "single quotes stripped")
check(q["C"] == "exported", "export prefix ignored")
check(q["D"] == "spaced", "surrounding whitespace trimmed")
check("NOT_A_PAIR" not in q, "line with no equals is skipped")

# A missing file is not an error, it is an empty result.
check(load_env(tmp / "does-not-exist.env") == {}, "missing file returns empty dict")

# A file that is one long comment, which is the failure mode where newlines
# were lost on copy. Every setting silently vanishes, so the smoke test must
# report a missing key rather than appear to work.
collapsed = tmp / "collapsed.env"
collapsed.write_text(
    "# Copy to .env NVIDIA_MODEL=x NVIDIA_API_KEY=y AWS_REGION=z\n", encoding="utf-8"
)
check(load_env(collapsed) == {}, "collapsed single-line file yields nothing")

# Masking must never reveal the whole secret.
secret = "nvapi-abcdefghijklmnopqrstuvwxyz123456"
masked = mask(secret)
check(secret not in masked, "full secret never appears in masked output")
check(masked.startswith("nvapi-"), "prefix survives for identification")
check(masked.endswith(f"({len(secret)} chars)"), f"length reported, got {masked}")
check(mask("") == "(empty)", "empty key is labelled")
check(mask("short") == "*****", "short key is fully masked")
check("short" not in mask("short"), "short key not revealed")

# Request body.
body = json.loads(build_request("model-x", "say hi"))
check(body["model"] == "model-x", "model in body")
check(body["temperature"] == 0, "temperature pinned for repeatability")
check(body["stream"] is False, "streaming off so one read gets the whole reply")
check(
    body["chat_template_kwargs"]["enable_thinking"] is False,
    "thinking disabled so reasoning does not leak into content",
)
check(
    json.loads(build_request("m", "p"))["chat_template_kwargs"] == {"enable_thinking": False},
    "thinking toggle serialises as JSON false, not the string False",
)
check(body["messages"][0]["content"] == "say hi", "prompt in body")
check("nvapi" not in json.dumps(body), "key never travels in the body")

# Response parsing.
content, usage = extract_reply(
    {
        "choices": [{"message": {"role": "assistant", "content": " READY "}}],
        "usage": {"prompt_tokens": 14, "completion_tokens": 2},
    }
)
check(content == "READY", "reply trimmed")
check(usage["prompt_tokens"] == 14, "usage read")

content, usage = extract_reply(
    {"choices": [{"message": {"content": None}}]}
)
check(content == "", "null content becomes empty string")
check(usage == {}, "missing usage becomes empty dict")

for bad in ({}, {"choices": []}, {"choices": None}):
    try:
        extract_reply(bad)
    except ValueError:
        check(True, "empty choices raises")
    else:
        raise AssertionError(f"expected ValueError for {bad}")

# Status hints.
check("key" in explain_status(401), "401 mentions the key")
check("model" in explain_status(404), "404 mentions the model")
check("rate limit" in explain_status(429), "429 mentions the rate limit")
check(explain_status(500) == "", "unknown status gets no invented advice")

print(f"{checks} assertions passed")
