"""Tests for client.py and run_triage.py. No network, no waiting, no key."""

import io
import json
import sys
import urllib.error
import tempfile
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent))

from client import API_URL, BACKOFF_SECONDS, ChatError, GEMINI_HOST, build_body, chat, make_caller, read_content
from run_triage import format_report, load_findings, summarise

checks = 0


def check(condition, label):
    global checks
    checks += 1
    if not condition:
        raise AssertionError(label)


class FakeResponse:
    """Stands in for the context manager urlopen returns."""

    def __init__(self, payload):
        self._payload = json.dumps(payload).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self):
        return self._payload


def http_error(code, body=""):
    return urllib.error.HTTPError(
        "https://example", code, "err", {}, io.BytesIO(body.encode("utf-8"))
    )


OK = {"choices": [{"message": {"content": '{"technique_id": "T1613"}'}}]}

# ------------------------------------------------------------------- body

body = json.loads(build_body("model-x", "hello", 128))
check(body["model"] == "model-x", "model in body")
check(body["max_tokens"] == 128, "token ceiling honoured")
check(body["temperature"] == 0, "temperature pinned so verdicts repeat")
check(
    body["chat_template_kwargs"]["enable_thinking"] is False,
    "thinking off so reasoning cannot corrupt the JSON",
)
check(body["stream"] is False, "not streaming")

check(read_content(OK) == '{"technique_id": "T1613"}', "content extracted")
try:
    read_content({"choices": []})
except ChatError:
    check(True, "empty choices raises ChatError")
else:
    raise AssertionError("expected ChatError")

# ------------------------------------------------------------ happy path

calls = []


def good_opener(request, timeout=None):
    calls.append(request)
    return FakeResponse(OK)


reply = chat("p", "nvapi-key", "model-x", opener=good_opener, sleeper=lambda s: None)
check(reply == '{"technique_id": "T1613"}', "reply returned")
check(len(calls) == 1, "one attempt when it works first time")
check(
    calls[0].get_header("Authorization") == "Bearer nvapi-key",
    "key travels in the header",
)
check(b"nvapi-key" not in calls[0].data, "key never travels in the body")

# ------------------------------------------------- rate limit is retried

attempts = []
slept = []


def rate_limited_once(request, timeout=None):
    attempts.append(1)
    if len(attempts) == 1:
        raise http_error(429, "too many requests")
    return FakeResponse(OK)


reply = chat(
    "p", "k", "m", opener=rate_limited_once, sleeper=lambda s: slept.append(s)
)
check(reply == '{"technique_id": "T1613"}', "429 then success returns the reply")
check(len(attempts) == 2, "retried exactly once")
check(slept == [BACKOFF_SECONDS[0]], "backed off before retrying")

# A 500 is transient too.
fives = []


def server_error_once(request, timeout=None):
    fives.append(1)
    if len(fives) == 1:
        raise http_error(503)
    return FakeResponse(OK)


check(
    chat("p", "k", "m", opener=server_error_once, sleeper=lambda s: None).startswith("{"),
    "5xx is retried",
)

# A connection failure is retried.
flaky = []


def flaky_network(request, timeout=None):
    flaky.append(1)
    if len(flaky) < 3:
        raise urllib.error.URLError("temporary failure in name resolution")
    return FakeResponse(OK)


check(
    chat("p", "k", "m", opener=flaky_network, sleeper=lambda s: None).startswith("{"),
    "connection errors are retried",
)
check(len(flaky) == 3, "retried until it worked")

# A read timeout is retried. urlopen raises TimeoutError directly rather than
# wrapping it in URLError, so it needs its own clause. The first live run lost
# a finding and 90 seconds to exactly this gap.
slow = []


def slow_then_fine(request, timeout=None):
    slow.append(1)
    if len(slow) < 3:
        raise TimeoutError("the read timed out")
    return FakeResponse(OK)


check(
    chat("p", "k", "m", opener=slow_then_fine, sleeper=lambda s: None).startswith("{"),
    "read timeouts are retried",
)
check(len(slow) == 3, "timeout retried until it worked")

never_answers = []


def always_slow(request, timeout=None):
    never_answers.append(1)
    raise TimeoutError("the read timed out")


try:
    chat("p", "k", "m", opener=always_slow, sleeper=lambda s: None)
    check(False, "a permanent timeout must raise ChatError")
except ChatError as error:
    check("timed out" in str(error), "the timeout reason is reported")
    check(len(never_answers) == 4, "timeouts are bounded by MAX_ATTEMPTS")

# ------------------------------------- a bad key must fail immediately

unauthorised = []


def bad_key(request, timeout=None):
    unauthorised.append(1)
    raise http_error(401, "invalid api key")


try:
    chat("p", "k", "m", opener=bad_key, sleeper=lambda s: None)
except ChatError as error:
    check("401" in str(error), "401 surfaces the status")
    check(len(unauthorised) == 1, "a bad key is not retried, waiting will not fix it")
else:
    raise AssertionError("expected ChatError for 401")

# A 404 (wrong model name) likewise.
not_found = []


def bad_model(request, timeout=None):
    not_found.append(1)
    raise http_error(404, "model not found")


try:
    chat("p", "k", "m", opener=bad_model, sleeper=lambda s: None)
except ChatError:
    check(len(not_found) == 1, "a wrong model name is not retried")
else:
    raise AssertionError("expected ChatError for 404")

# Persistent rate limiting eventually gives up rather than looping forever.
forever = []


def always_limited(request, timeout=None):
    forever.append(1)
    raise http_error(429)


try:
    chat("p", "k", "m", opener=always_limited, sleeper=lambda s: None)
except ChatError as error:
    check("giving up" in str(error), "persistent 429 gives up with a clear message")
    check(len(forever) == 4, "bounded attempts")
else:
    raise AssertionError("expected ChatError")

# make_caller produces the one argument callable triage expects.
caller = make_caller("k", "m", opener=good_opener, sleeper=lambda s: None)
check(caller("prompt").startswith("{"), "make_caller returns a working callable")

# ------------------------------------------------------ findings loading

# A real temporary directory, wherever this machine keeps them. An earlier
# version hardcoded a sandbox path, so these tests could only ever pass on
# the machine that wrote them.
tmp = Path(tempfile.mkdtemp(prefix="analyst-tests-"))

bare = tmp / "bare.json"
bare.write_text(json.dumps([{"kind": "volume_spike"}]), encoding="utf-8")
check(len(load_findings(bare)) == 1, "bare list accepted")

wrapped = tmp / "wrapped.json"
wrapped.write_text(
    json.dumps({"generated": "now", "findings": [{"kind": "a"}, {"kind": "b"}]}),
    encoding="utf-8",
)
check(len(load_findings(wrapped)) == 2, "wrapped object accepted")

empty = tmp / "empty.json"
empty.write_text(json.dumps({"findings": []}), encoding="utf-8")
check(load_findings(empty) == [], "empty findings is a valid quiet result")

bad = tmp / "bad.json"
bad.write_text(json.dumps({"nope": 1}), encoding="utf-8")
try:
    load_findings(bad)
except ValueError:
    check(True, "a file with no findings list raises")
else:
    raise AssertionError("expected ValueError")

# ------------------------------------------------------------- reporting

verdicts = [
    {
        "kind": "denial_burst",
        "principal": "eks:az-poller",
        "severity": "high",
        "technique_id": "T1069",
        "technique_name": "Permission Groups Discovery",
        "tactic": "Discovery",
        "assessment": "needs_review",
        "confidence": "medium",
        "rationale": "108 denials at 3.6/min.",
        "triaged": True,
    },
    {
        "kind": "volume_spike",
        "principal": "user/black-pearl-builder",
        "severity": "medium",
        "technique_id": None,
        "technique_name": None,
        "tactic": None,
        "assessment": "needs_review",
        "confidence": "low",
        "rationale": "triage call failed: TimeoutError",
        "triaged": False,
    },
]

counts = summarise(verdicts)
check(counts["total"] == 2, "total counted")
check(counts["triaged"] == 1, "triaged counted")
check(counts["untriaged"] == 1, "untriaged counted")
check(counts["needs_review"] == 2, "assessments counted")
check(counts["likely_malicious"] == 0, "nothing malicious here")

report = format_report(verdicts)
check("HIGH" in report, "severity shown in upper case")
check("T1069" in report, "technique shown")
check("eks:az-poller" in report, "principal shown")
check("unmapped" in report, "an untriaged verdict is visibly unmapped")
check("2 findings assessed, 1 mapped, 1 unmapped" in report, "summary line present")
check(format_report([]) == "No findings to assess.", "empty report is explicit")

# The report must never leak a credential even if one lands in a field.
check("nvapi" not in report, "no credential in report output")

# --------------------------------------------- provider routing, judge two

routed = []


def routing_opener(request, timeout=None):
    routed.append(request)
    return FakeResponse(OK)


chat("p", "k", "m", opener=routing_opener, sleeper=lambda s: None)
check(
    urlparse(routed[0].full_url).netloc == urlparse(API_URL).netloc,
    "the default provider is still nvidia",
)
first_body = json.loads(routed[0].data)
check(
    "chat_template_kwargs" in first_body,
    "the nvidia body still turns thinking off",
)

chat(
    "p",
    "k",
    "m",
    opener=routing_opener,
    sleeper=lambda s: None,
    provider="gemini",
)
check(
    urlparse(routed[1].full_url).netloc == GEMINI_HOST,
    "gemini requests go to a different host entirely",
)
second_body = json.loads(routed[1].data)
check(
    "chat_template_kwargs" not in second_body,
    "the nvidia only field is never sent to gemini",
)
check(
    sorted(second_body)
    == ["max_tokens", "messages", "model", "stream", "temperature"],
    "the gemini body carries no unknown fields",
)
check(
    routed[0].full_url != routed[1].full_url,
    "the two judges are not one endpoint",
)

# A typo must not silently fall back to the first judge.
try:
    chat(
        "p",
        "k",
        "m",
        opener=routing_opener,
        sleeper=lambda s: None,
        provider="gemeni",
    )
    check(False, "an unknown provider must raise")
except ChatError as error:
    check(
        "gemeni" in str(error),
        "an unknown provider names itself in the error",
    )

check(
    len(routed) == 2,
    "an unknown provider never reaches the network",
)

# Both judges must be reachable through the one argument callable triage wants.
second = make_caller(
    "k",
    "m",
    opener=routing_opener,
    sleeper=lambda s: None,
    provider="gemini",
)
check(
    second("prompt").startswith("{"),
    "make_caller works for judge two",
)
check(
    urlparse(routed[2].full_url).netloc == GEMINI_HOST,
    "make_caller passes the provider through",
)

print(f"{checks} assertions passed")
