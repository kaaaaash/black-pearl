"""Tests for the only module that can change a cluster.

No cluster is involved. The runner is injected, so every assertion is about
what command would be issued and under what conditions, which is the part
that has to be right before anything real is at stake.

The most important tests here are the ones where nothing runs at all.
"""

from __future__ import annotations

import os

from responder.execute import (
    ALLOWED_ACTIONS,
    KILL_SWITCH,
    command_for,
    enabled,
    execute,
)
from responder.plan import plan
from responder.record import validate


passed = 0
failed = 0


def check(condition, label):
    global passed, failed

    if condition:
        passed += 1
    else:
        failed += 1
        print("FAILED: " + label)


class Runner:
    """A stand-in for kubectl that records what it was asked to do."""

    def __init__(self, code=0, out="ok", err=""):
        self.calls = []
        self.reply = (code, out, err)

    def __call__(self, argv):
        self.calls.append(argv)
        return self.reply


def switch_on():
    os.environ[KILL_SWITCH] = "yes"


def switch_off():
    os.environ.pop(KILL_SWITCH, None)


def planned(**overrides):
    base = {
        "principal": "arn:aws:iam::974066991644:user/black-pearl-builder",
        "finding_kind": "new_resource",
        "technique_id": "T1609",
        "assessment": "likely_malicious",
        "confidence": "high",
        "action": "label_pod_quarantined",
        "target": "default/web-1",
        "mode": "dry_run",
        "outcome": "planned",
        "reason": "planned from finding evidence",
        "detail": {
            "namespace": "default",
            "name": "web-1",
            "resource": "pods/exec",
        },
    }

    base.update(overrides)
    return base


# Every action this module implements is permitted, and has a command.

check(
    set(ALLOWED_ACTIONS)
    == {
        "label_pod_quarantined",
        "delete_pod",
        "revoke_cluster_role_binding",
        "cordon_node",
    },
    "the allowlist names all four actions",
)

check(
    all(
        command_for(action, "default", "thing") is not None
        for action in ALLOWED_ACTIONS
    ),
    "every allowed action has a command",
)

check(
    command_for("rm_minus_rf", "default", "web-1") is None,
    "an unknown action has no command",
)


# Idempotency is a property of the commands themselves.

check(
    "--overwrite"
    in command_for(
        "label_pod_quarantined",
        "default",
        "web-1",
    ),
    "labelling overwrites",
)

check(
    "--ignore-not-found"
    in command_for(
        "delete_pod",
        "default",
        "web-1",
    ),
    "pod deletion tolerates a missing pod",
)

check(
    "--ignore-not-found"
    in command_for(
        "revoke_cluster_role_binding",
        "cluster-scoped",
        "demo-escalate",
    ),
    "revocation tolerates a missing binding",
)

check(
    "-n"
    in command_for(
        "delete_pod",
        "kube-node-lease",
        "x",
    ),
    "namespaced actions are namespaced",
)

check(
    "-n"
    not in command_for(
        "revoke_cluster_role_binding",
        "cluster-scoped",
        "x",
    ),
    "cluster-scoped actions are not",
)


# The kill switch. Off means nothing runs, not even a read.

switch_off()

check(
    enabled() is False,
    "an unset switch is off",
)

runner = Runner()

results = execute(
    [planned()],
    runner=runner,
)

check(
    len(results) == 1,
    "a disabled run still reports on every planned decision",
)

check(
    results[0]["outcome"] == "refused",
    "and refuses it",
)

check(
    results[0]["mode"] == "execute",
    "recorded against the mode it was attempted in",
)

check(
    KILL_SWITCH in results[0]["reason"],
    "naming the switch, so the refusal is not mistaken for a bug",
)

check(
    runner.calls == [],
    "nothing was run",
)


os.environ[KILL_SWITCH] = "no"

check(
    enabled() is False,
    "an explicit no is off",
)

os.environ[KILL_SWITCH] = "YES"

check(
    enabled() is True,
    "the switch is not case sensitive",
)


# With the switch on, the guardrails are checked again anyway.

switch_on()

runner = Runner()

results = execute(
    [
        planned(
            target="kube-system/etcd-1",
            detail={
                "namespace": "kube-system",
                "name": "etcd-1",
            },
        )
    ],
    runner=runner,
)

check(
    results[0]["outcome"] == "refused",
    "a protected namespace is refused at execution time too",
)

check(
    runner.calls == [],
    "and no command reaches the cluster",
)


runner = Runner()

results = execute(
    [planned(action="rm_minus_rf")],
    runner=runner,
)

check(
    results[0]["outcome"] == "refused",
    "an action off the allowlist is refused",
)

check(
    runner.calls == [],
    "and nothing is run",
)


# Only planned decisions are acted on.

runner = Runner()

results = execute(
    [
        planned(outcome="refused"),
        planned(outcome="succeeded"),
    ],
    runner=runner,
)

check(
    results == [],
    "already decided entries are left alone",
)

check(
    runner.calls == [],
    "and nothing is re-run",
)


# The happy path.

runner = Runner(
    0,
    "pod/web-1 labeled",
    "",
)

results = execute(
    [planned()],
    runner=runner,
)

check(
    results[0]["outcome"] == "succeeded",
    "a clean exit succeeds",
)

check(
    results[0]["reason"] == "pod/web-1 labeled",
    "and reports what kubectl said",
)

check(
    runner.calls
    == [
        [
            "kubectl",
            "label",
            "pod",
            "web-1",
            "-n",
            "default",
            "quarantine=true",
            "--overwrite",
        ]
    ],
    "with the exact command",
)

check(
    results[0]["detail"]["resource"] == "pods/exec",
    "the plan's detail is carried through",
)

check(
    results[0]["detail"]["command"].startswith(
        "kubectl label"
    ),
    "and the command is on the record",
)


# Failure is reported, not raised.

runner = Runner(
    1,
    "",
    'Error from server (NotFound): pods "web-1" not found',
)

results = execute(
    [planned()],
    runner=runner,
)

check(
    results[0]["outcome"] == "failed",
    "a non-zero exit fails",
)

check(
    "NotFound" in results[0]["reason"],
    "carrying the error text",
)

check(
    results[0]["detail"]["exit_code"] == 1,
    "and the exit code",
)


runner = Runner(
    124,
    "",
    "timed out after 20 seconds",
)

results = execute(
    [planned()],
    runner=runner,
)

check(
    results[0]["outcome"] == "failed",
    "a timeout fails rather than hanging the run",
)


# Whatever comes out of here has to be recordable.

runner = Runner()

both = execute(
    plan(
        [
            {
                "kind": "new_resource",
                "principal": "dev",
                "technique_id": "T1609",
                "assessment": "likely_malicious",
                "confidence": "high",
                "resource": "pods/exec",
                "objects": ["default/web-1"],
            }
        ]
    ),
    runner=runner,
)

check(
    len(both) == 1,
    "a real plan executes",
)

check(
    validate(both) is None,
    "and every execution result is accepted by the chest",
)


switch_off()

print("{} assertions passed".format(passed))

if failed:
    print("{} assertions failed".format(failed))
    raise SystemExit(1)