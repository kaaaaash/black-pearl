"""Tests for audit log target resolution.

No cluster and no credentials. Every rule is exercised against synthetic
events, and the one function that talks to CloudWatch is injected.

The stage constant is imported rather than written out, because the value the
collector filters on is the collector's business and a copy of it here would
be a second source of truth waiting to disagree.
"""

from __future__ import annotations

from hunter.baseline import COUNTED_STAGE
from responder.plan import plan
from responder.resolve import (
    enrich,
    needs_resolution,
    resolve_access_key_id,
    resolve_from_events,
)


passed = 0
failed = 0


def check(condition, label):
    global passed, failed

    if condition:
        passed += 1
    else:
        failed += 1
        print("FAILED: " + label)


BUILDER = "arn:aws:iam::974066991644:user/black-pearl-builder"


def exec_event(
    user,
    namespace,
    name,
    stage=COUNTED_STAGE,
    access_key_id=None,
):
    user_info = {"username": user}
    if access_key_id is not None:
        user_info["extra"] = {"accessKeyId": [access_key_id]}
    return {
        "stage": stage,
        "user": user_info,
        "verb": "create",
        "objectRef": {
            "resource": "pods",
            "subresource": "exec",
            "namespace": namespace,
            "name": name,
        },
    }


def binding_event(user, name):
    return {
        "stage": COUNTED_STAGE,
        "user": {"username": user},
        "verb": "create",
        "objectRef": {
            "apiGroup": "rbac.authorization.k8s.io",
            "resource": "clusterrolebindings",
            "name": name,
        },
    }


def verdict(**overrides):
    base = {
        "kind": "new_resource",
        "principal": BUILDER,
        "resource": "pods/exec",
        "objects": [],
        "severity": "high",
        "technique_id": "T1609",
        "assessment": "likely_malicious",
        "confidence": "high",
    }

    base.update(overrides)
    return base


def refuse_fetch(cluster, region, minutes):
    raise AssertionError(
        "the audit log must not be queried when nothing needs resolving"
    )


# Which verdicts are worth a lookup at all.

check(
    needs_resolution(verdict()) is True,
    "an actionable verdict with no target needs resolution",
)

check(
    needs_resolution(verdict(objects=["default/web-1"])) is False,
    "a verdict that already names its target does not",
)

check(
    needs_resolution(verdict(assessment="needs_review")) is False,
    "a verdict we would never act on does not",
)

check(
    needs_resolution(verdict(resource=None)) is False,
    "a verdict with no resource has nothing to look up",
)


# The pure resolver.

events = [
    exec_event(BUILDER, "default", "web-1"),
    exec_event(BUILDER, "default", "web-1"),
    exec_event(BUILDER, "default", "api-2"),
    exec_event(
        "system:serviceaccount:default:default",
        "default",
        "other-1",
    ),
    binding_event(BUILDER, "demo-escalate"),
    exec_event(
        BUILDER,
        "default",
        "ignored-1",
        stage="RequestReceived",
    ),
]

check(
    resolve_from_events(
        events,
        BUILDER,
        "pods/exec",
    )
    == ["default/api-2", "default/web-1"],
    "the principal's own exec targets are found, sorted and deduplicated",
)

check(
    resolve_from_events(
        events,
        BUILDER,
        "rbac.authorization.k8s.io/clusterrolebindings",
    )
    == ["cluster-scoped/demo-escalate"],
    "a cluster-scoped object resolves without a namespace",
)

check(
    "default/other-1"
    not in resolve_from_events(
        events,
        BUILDER,
        "pods/exec",
    ),
    "another principal's activity is not attributed to ours",
)

check(
    "default/ignored-1"
    not in resolve_from_events(
        events,
        BUILDER,
        "pods/exec",
    ),
    "an uncounted stage is ignored, as the collector ignores it",
)

check(
    resolve_from_events(
        events,
        BUILDER,
        "secrets",
    )
    == [],
    "a resource nobody touched resolves to nothing",
)

check(
    resolve_from_events(
        [],
        BUILDER,
        "pods/exec",
    )
    == [],
    "an empty window resolves to nothing",
)

check(
    resolve_from_events(
        [
            {
                "stage": COUNTED_STAGE,
                "user": {},
                "objectRef": {},
            }
        ],
        BUILDER,
        "pods/exec",
    )
    == [],
    "an event with no user is skipped rather than crashing",
)


KEY_ID = "AKIAIOSFODNN7EXAMPLE"
key_events = [
    exec_event(BUILDER, "default", "web-1", access_key_id=KEY_ID),
    exec_event(BUILDER, "default", None, access_key_id=KEY_ID),
]
check(
    resolve_access_key_id(key_events, BUILDER, "pods/exec") == KEY_ID,
    "one consistent exact key ID resolves for matching audit events",
)
check(
    resolve_access_key_id(
        key_events + [
            exec_event(BUILDER, "default", "web-2", access_key_id="AKIA1234567890ABCDEF")
        ],
        BUILDER,
        "pods/exec",
    ) is None,
    "multiple key IDs are ambiguous and refused",
)
check(
    resolve_access_key_id(
        [
            exec_event(BUILDER, "default", "web-1", access_key_id=KEY_ID),
            exec_event(BUILDER, "default", "web-2"),
        ],
        BUILDER,
        "pods/exec",
    ) is None,
    "partial key metadata is not treated as complete evidence",
)


crowd = [
    exec_event(
        BUILDER,
        "default",
        "pod-{}".format(n),
    )
    for n in range(9)
]

check(
    len(
        resolve_from_events(
            crowd,
            BUILDER,
            "pods/exec",
        )
    )
    == 5,
    "the number of resolved targets is capped",
)


node = "system:node:ip-10-0-1-122.ap-south-1.compute.internal"

check(
    resolve_from_events(
        [exec_event(node, "default", "web-1")],
        node,
        "pods/exec",
    )
    == ["default/web-1"],
    "a node principal resolves after normalisation",
)


# Enrichment, with the network injected.

untouched, stats = enrich(
    [verdict(objects=["default/web-1"])],
    "black-pearl",
    "ap-south-1",
    20,
    fetch=refuse_fetch,
)

check(
    stats["attempted"] == 0,
    "nothing is attempted when every verdict has a target",
)

check(
    untouched[0]["objects"] == ["default/web-1"],
    "and the verdict is returned unchanged",
)


filled, stats = enrich(
    [verdict()],
    "black-pearl",
    "ap-south-1",
    20,
    fetch=lambda c, r, m: events,
)

check(
    stats["attempted"] == 1,
    "one verdict was attempted",
)

check(
    stats["resolved"] == 1,
    "and one was resolved",
)

check(
    filled[0]["objects"]
    == ["default/api-2", "default/web-1"],
    "with the targets from the audit log",
)

check(
    filled[0]["target_source"] == "audit_log",
    "marked as coming from the audit log",
)


empty, stats = enrich(
    [verdict(resource="secrets")],
    "black-pearl",
    "ap-south-1",
    20,
    fetch=lambda c, r, m: events,
)

check(
    stats["resolved"] == 0,
    "a verdict the audit log cannot help is left alone",
)

check(
    empty[0].get("objects") == [],
    "with no target invented for it",
)

check(
    "target_source" not in empty[0],
    "and no claim about where a target came from",
)


principal_only, stats = enrich(
    [verdict()],
    "black-pearl",
    "ap-south-1",
    20,
    fetch=lambda c, r, m: [
        exec_event(BUILDER, "default", None, access_key_id=KEY_ID)
    ],
)
check(
    principal_only[0].get("access_key_id") == KEY_ID,
    "an exact key ID is retained when no object name was resolved",
)
check(
    stats["credentials_resolved"] == 1,
    "the resolver counts the principal-level target separately",
)
check(
    plan(principal_only)[0]["action"] == "deactivate_iam_access_key",
    "the third rung reaches a specific principal action",
)


# The rung used reaches the decision, and therefore the chest.

from_finding = plan(
    [verdict(objects=["default/web-1"])]
)

check(
    from_finding[0]["detail"]["target_source"] == "finding",
    "a target from the finding is recorded as such",
)

check(
    from_finding[0]["reason"]
    == "planned from finding evidence",
    "and the reason says so",
)


from_audit = plan(filled)

check(
    from_audit[0]["detail"]["target_source"] == "audit_log",
    "a resolved target is recorded as resolved",
)

check(
    "audit_log" in from_audit[0]["reason"],
    "and the reason distinguishes it from direct evidence",
)


print("{} assertions passed".format(passed))

if failed:
    print("{} assertions failed".format(failed))
    raise SystemExit(1)
