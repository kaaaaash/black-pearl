"""Telling a human, without the response depending on it.

A quarantine that nobody hears about is only half a response. Day 6 ended with
a pod contained and a role binding revoked in a ledger that a person would
have to know existed, and know SQL, in order to read.

The rule this module is built around is that notification is the least
important step in the chain and must behave accordingly. Every path returns a
result dictionary and no path raises.

If the webhook is unset, if Slack is down, if Slack returns 500, the
containment has already happened and been sealed, and a failure to announce it
must never be allowed to look like a failure to act.

That is also why nothing here writes to the chest: the ledger records what was
done to the cluster, not what we managed to say about it afterwards.

The webhook URL is read from the environment and never returned, logged or
included in any message. It is a credential, and this project has already had
one credential pasted where it could be read.
"""

import json
import os
import urllib.error
import urllib.request

WEBHOOK_ENV = "SLACK_WEBHOOK_URL"
TIMEOUT_SECONDS = 10

# Slack renders long messages badly and an operator will not read forty lines.
MAX_LINES = 12

# Outcomes worth waking somebody for. A refusal is a decision not to touch the
# cluster, which belongs in the ledger rather than in a notification.
ANNOUNCED_OUTCOMES = ("planned", "succeeded", "unchanged", "failed")


def webhook_url(environ=None):
    """Return the configured webhook without exposing it elsewhere."""

    env = os.environ if environ is None else environ
    return str(env.get(WEBHOOK_ENV) or "").strip()


def tally(decisions):
    """Count outcomes in a compact human-readable form."""

    counts = {}

    for item in decisions:
        outcome = str(item.get("outcome") or "unknown")
        counts[outcome] = counts.get(outcome, 0) + 1

    return ", ".join(
        "{} {}".format(counts[name], name)
        for name in sorted(counts)
    )


def build_message(report):
    """Build the Slack message without including the webhook."""

    decisions = report.get("decisions") or []
    counted = tally(decisions)

    lines = [
        "Black Pearl responder, mode {}, run {}".format(
            report.get("mode") or "unknown",
            report.get("run_id") or "unknown",
        ),
        counted or "no decisions",
    ]

    announced = [
        item
        for item in decisions
        if str(item.get("outcome")) in ANNOUNCED_OUTCOMES
    ]

    for item in announced[:MAX_LINES]:
        detail = item.get("detail") or {}
        note = ""

        if detail.get("rule_override"):
            note = (
                " (acted on a structural rule, the model assessed "
                "this as {})"
            ).format(
                detail.get("model_assessment") or "nothing usable"
            )

        if detail.get("judges_disagree"):
            note += (
                " (the judges split, the first said {}, "
                "the second said {})"
            ).format(
                detail.get("model_assessment") or "nothing usable",
                detail.get("second_assessment") or "nothing usable",
            )
        elif detail.get("second_state") == "unavailable":
            note += " (the second judge was unavailable)"

        lines.append(
            "{} {} on {}{}".format(
                item.get("outcome"),
                item.get("action"),
                item.get("target"),
                note,
            )
        )

    if len(announced) > MAX_LINES:
        lines.append(
            "and {} more, see the ledger".format(
                len(announced) - MAX_LINES
            )
        )

    return "\n".join(lines)


def post(url, message, opener=None):
    """Post to Slack and convert every transport failure into a result."""

    send = opener or urllib.request.urlopen

    try:
        request = urllib.request.Request(
            url,
            data=json.dumps({"text": message}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with send(request, timeout=TIMEOUT_SECONDS) as response:
            status = getattr(response, "status", None)
            accepted = isinstance(status, int) and 200 <= status < 300
            return {
                "sent": accepted,
                "reason": "slack {} the message, status {}".format(
                    "accepted" if accepted else "did not accept",
                    status if isinstance(status, int) else "unknown",
                ),
            }

    except urllib.error.HTTPError as error:
        return {
            "sent": False,
            "reason": "slack returned status {}".format(error.code),
        }

    except Exception as error:
        # Transport and malformed-URL exceptions can include the credential
        # in their text. Persist only the exception type in the run report.
        return {
            "sent": False,
            "reason": "slack notification failed: {}".format(
                type(error).__name__
            ),
        }


def notify(report, environ=None, opener=None):
    """Announce a response run. Never raises, and never returns the webhook."""

    message = build_message(report)
    url = webhook_url(environ)

    if not url:
        return {
            "sent": False,
            "reason": "no webhook configured, nothing was announced",
            "message": message,
        }

    result = post(url, message, opener=opener)
    result["message"] = message

    return result