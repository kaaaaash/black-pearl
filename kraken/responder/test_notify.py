"""Checks on the notifier, including that it fails quietly and leaks nothing."""

import json
import urllib.error
from pathlib import Path

from responder.notify import (
    MAX_LINES,
    build_message,
    notify,
    tally,
    webhook_url,
)

KRAKEN = Path(__file__).resolve().parent.parent
REPORT_FILE = KRAKEN / "response-day7-dryrun.json"

SECRET = (
    "https://hooks.slack.com/services/"
    "T000/B000/xxxxxxxxSECRETxxxxxxxx"
)

passed = 0


def check(condition, message):
    global passed

    if not condition:
        raise AssertionError(message)

    passed += 1


class Response:
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def accepting(request, timeout=None):
    return Response()


class RejectedResponse(Response):
    status = 500


def rejected_without_exception(request, timeout=None):
    return RejectedResponse()


def refusing(request, timeout=None):
    raise urllib.error.HTTPError(
        request.full_url,
        500,
        "server error",
        {},
        None,
    )


def unreachable(request, timeout=None):
    raise urllib.error.URLError("name or service not known")


def decision(**overrides):
    base = {
        "outcome": "succeeded",
        "action": "revoke_cluster_role_binding",
        "target": "cluster-scoped/demo-escalate",
        "detail": {},
    }

    base.update(overrides)
    return base


def report(*decisions):
    return {
        "run_id": "abc123",
        "mode": "execute",
        "decisions": list(decisions),
    }


# The message.

message = build_message(report(decision()))

check("abc123" in message, "the message names the run")
check("execute" in message, "the message names the mode")
check("demo-escalate" in message, "the message names the target")
check("1 succeeded" in message, "the message counts the outcomes")

check(tally([]) == "", "an empty run has no tally")

check(
    tally([
        decision(outcome="planned"),
        decision(outcome="planned"),
    ]) == "2 planned",
    "outcomes are counted",
)


refusals_only = build_message(
    report(
        decision(
            outcome="refused",
            action="none",
            target="none",
        )
    )
)

check(
    "1 refused" in refusals_only,
    "refusals are counted in the tally",
)

check(
    "none on none" not in refusals_only,
    "but refusals are not listed line by line",
)


# The disagreement is the part a human most needs to see.

over = build_message(
    report(
        decision(
            detail={
                "rule_override": True,
                "model_assessment": "benign_expected",
            }
        )
    )
)

check(
    "structural rule" in over,
    "an override says so",
)

check(
    "benign_expected" in over,
    "and says what the model thought",
)


unusable = build_message(
    report(
        decision(
            detail={
                "rule_override": True,
                "model_assessment": None,
            }
        )
    )
)

check(
    "nothing usable" in unusable,
    "an override with no model opinion says that plainly",
)


agreed = build_message(
    report(
        decision(
            detail={
                "rule_override": False,
                "model_assessment": "likely_malicious",
            }
        )
    )
)

check(
    "structural rule" not in agreed,
    "agreement is not announced as an override",
)


# Long runs are truncated rather than dumped.

many = build_message(
    report(*[
        decision()
        for _ in range(MAX_LINES + 4)
    ])
)

check(
    "and 4 more, see the ledger" in many,
    "a long run is truncated with a pointer to the ledger",
)

check(
    len(many.splitlines()) == MAX_LINES + 3,
    "and the message stays a readable length",
)


# No webhook is a normal outcome, not an error.

quiet = notify(
    report(decision()),
    environ={},
)

check(
    quiet["sent"] is False,
    "with no webhook nothing is sent",
)

check(
    "no webhook configured" in quiet["reason"],
    "and the reason says so",
)

check(
    "demo-escalate" in quiet["message"],
    "the message is still built, so it can be printed locally",
)


# Failures are reported, never raised.

check(
    notify(
        report(decision()),
        environ={"SLACK_WEBHOOK_URL": SECRET},
        opener=accepting,
    )["sent"] is True,
    "a good webhook sends",
)

check(
    notify(
        report(decision()),
        environ={"SLACK_WEBHOOK_URL": SECRET},
        opener=refusing,
    )["sent"] is False,
    "a 500 from slack is a failure, not an exception",
)

check(
    notify(
        report(decision()),
        environ={"SLACK_WEBHOOK_URL": SECRET},
        opener=rejected_without_exception,
    )["sent"] is False,
    "a non-2xx response is not reported as delivered",
)

check(
    "500" in notify(
        report(decision()),
        environ={"SLACK_WEBHOOK_URL": SECRET},
        opener=refusing,
    )["reason"],
    "and the status is reported",
)

check(
    notify(
        report(decision()),
        environ={"SLACK_WEBHOOK_URL": SECRET},
        opener=unreachable,
    )["sent"] is False,
    "an unreachable slack is a failure, not an exception",
)


# The webhook is a credential and must not appear in anything we return.

for opener in (accepting, refusing, unreachable):
    result = notify(
        report(decision()),
        environ={"SLACK_WEBHOOK_URL": SECRET},
        opener=opener,
    )

    check(
        SECRET not in json.dumps(result),
        "the webhook never appears in the result",
    )

    check(
        "SECRET" not in json.dumps(result),
        "not even in part",
    )


check(
    webhook_url({}) == "",
    "a missing webhook reads as empty",
)

check(
    webhook_url({
        "SLACK_WEBHOOK_URL": "  " + SECRET + "  "
    }) == SECRET,
    "a webhook is stripped of stray whitespace",
)


# And it survives a real report from disk.

real = json.loads(REPORT_FILE.read_text())
real_message = build_message(real)

check(
    "dry_run" in real_message,
    "the committed Day 7 report renders",
)

check(
    "demo-escalate" in real_message,
    "and names the escalation that Day 6 left alone",
)

print("{} assertions passed".format(passed))