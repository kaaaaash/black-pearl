"""Responder planning tests.

The Responder is the only component that can change a cluster. It gets tests
before it gets credentials.

Every refusal below is a case where acting would have been worse than doing
nothing: a protected namespace, an unnamed target, a verdict the Analyst was
not confident about, or a resource nobody has decided how to contain.
"""

from __future__ import annotations

import json
from pathlib import Path

from responder.plan import (
    MAX_TARGETS,
    PROTECTED_NAMESPACES,
    action_for,
    plan,
    split_target,
)


KRAKEN = Path(__file__).resolve().parents[1]
VERDICTS_FILE = KRAKEN / "verdicts-day5-attack.json"

CHEST_COLUMNS = {
    "principal",
    "finding_kind",
    "technique_id",
    "assessment",
    "confidence",
    "action",
    "target",
    "mode",
    "outcome",
    "reason",
    "detail",
}

passed = 0
failed = 0


def check(condition, label):
    global passed, failed

    if condition:
        passed += 1
    else:
        failed += 1
        print("FAILED: " + label)


def verdict(**overrides):
    base = {
        "kind": "new_resource",
        "principal": "arn:aws:iam::974066991644:user/black-pearl-builder",
        "severity": "high",
        "technique_id": "T1609",
        "assessment": "likely_malicious",
        "confidence": "high",
        "resource": "pods/exec",
        "objects": ["default/web-1"],
    }

    base.update(overrides)
    return base


def outcomes(decisions):
    return [item["outcome"] for item in decisions]


# Resource mapping matches on the tail of the key, as the detector does.

check(
    action_for("pods/exec") == "label_pod_quarantined",
    "exec maps to quarantine",
)

check(
    action_for("rbac.authorization.k8s.io/clusterrolebindings")
    == "revoke_cluster_role_binding",
    "a grouped rbac key maps to revocation",
)

check(
    action_for("secrets") is None,
    "secrets have no mapped action, because rotation is a human decision",
)

check(
    action_for("pods") == "delete_pod",
    "ordinary pods can reach the explicit delete action",
)

check(
    action_for("core/nodes") == "cordon_node",
    "nodes can reach the explicit cordon action",
)

check(
    action_for("") is None,
    "an empty resource maps to nothing",
)

check(
    action_for(None) is None,
    "a missing resource maps to nothing",
)


# Targets split into namespace and name.

check(
    split_target("default/web-1") == ("default", "web-1"),
    "a namespaced target splits",
)

check(
    split_target("cluster-scoped/demo-escalate")
    == ("cluster-scoped", "demo-escalate"),
    "a cluster-scoped target splits",
)

check(
    split_target("web-1") == ("cluster-scoped", "web-1"),
    "a bare name is treated as cluster-scoped",
)


# The happy path, which is still only a proposal.

single = plan([verdict()])

check(
    len(single) == 1,
    "one named target yields one decision",
)

check(
    single[0]["outcome"] == "planned",
    "an actionable verdict with a name is planned",
)

check(
    single[0]["action"] == "label_pod_quarantined",
    "and carries the mapped action",
)

check(
    single[0]["mode"] == "dry_run",
    "and defaults to dry run",
)

check(
    set(single[0]) == CHEST_COLUMNS,
    "a decision matches the columns of the chest exactly",
)

check(
    single[0]["detail"]["name"] == "web-1",
    "and the detail names the object",
)


# Every rung of the refusal ladder.

check(
    outcomes(plan([verdict(assessment="needs_review")])) == ["refused"],
    "needs_review is never acted on",
)

check(
    outcomes(plan([verdict(assessment="benign_expected")])) == ["refused"],
    "benign_expected is never acted on",
)

check(
    outcomes(plan([verdict(assessment=None)])) == ["refused"],
    "a missing assessment is never acted on",
)

check(
    outcomes(plan([verdict(resource="secrets")])) == ["refused"],
    "an unmapped resource is refused",
)

check(
    outcomes(plan([verdict(objects=[])])) == ["refused"],
    "a verdict with no named object is refused",
)

check(
    plan([verdict(objects=[])])[0]["target"] == "unresolved",
    "and says so rather than inventing a target",
)

principal_only = plan([
    verdict(
        objects=[],
        access_key_id="AKIAIOSFODNN7EXAMPLE",
        credential_source="audit_log",
    )
])[0]
check(
    principal_only["action"] == "deactivate_iam_access_key"
    and principal_only["outcome"] == "planned",
    "an exact IAM user key enables the principal-level rung",
)
check(
    principal_only["detail"]["response_rung"] == 3,
    "the principal-level action records rung three",
)
check(
    principal_only["detail"]["access_key_id"] == "AKIAIOSFODNN7EXAMPLE",
    "the exact key identifier is retained for the action",
)

no_key = plan([verdict(objects=[])])[0]
check(
    no_key["outcome"] == "refused"
    and no_key["detail"]["response_rung"] == 4,
    "the final rung writes a refusal when no exact credential is known",
)

role_key = plan([
    verdict(
        principal="arn:aws:sts::974066991644:assumed-role/DevOps/alice",
        objects=[],
        access_key_id="AKIAIOSFODNN7EXAMPLE",
    )
])[0]
check(
    role_key["outcome"] == "refused",
    "an IAM role session is not treated as a directly manageable user key",
)

temporary_key = plan([
    verdict(objects=[], access_key_id="ASIAIOSFODNN7EXAMPLE")
])[0]
check(
    temporary_key["outcome"] == "refused",
    "temporary credentials never reach the IAM user key action",
)

check(
    outcomes(plan([verdict(objects=[""])])) == ["refused"],
    "an empty name is refused",
)


for namespace in PROTECTED_NAMESPACES:
    check(
        outcomes(
            plan(
                [
                    verdict(
                        objects=[namespace + "/anything"]
                    )
                ]
            )
        )
        == ["refused"],
        "the {} namespace is protected".format(namespace),
    )


# Nothing is ever silently dropped.

many = plan(
    [
        verdict(),
        verdict(assessment="needs_review"),
        verdict(resource="secrets"),
    ]
)

check(
    len(many) == 3,
    "every verdict produces a decision, including the refused ones",
)


# Blast radius.

crowd = plan(
    [
        verdict(
            objects=[
                "default/pod-{}".format(n)
                for n in range(8)
            ]
        )
    ],
    max_targets=3,
)

check(
    outcomes(crowd).count("planned") == 3,
    "the cap limits what one run may propose",
)

check(
    outcomes(crowd).count("refused") == 5,
    "and the rest are refused rather than dropped",
)

check(
    len(crowd) == 8,
    "so the record still accounts for all eight objects",
)

check(
    MAX_TARGETS == 10,
    "the default cap is stated in one place",
)


# An unknown mode must not silently become a dry run.

try:
    plan([verdict()], mode="whatever")
    check(False, "an unknown mode raises")
except ValueError:
    check(True, "an unknown mode raises")


# Real verdicts from the Day 5 attack predate every target field.

with open(VERDICTS_FILE, encoding="utf-8") as handle:
    day5 = json.load(handle)

decisions = plan(day5)

check(
    len(decisions) == len(day5),
    "each Day 5 verdict produces one decision",
)

check(
    outcomes(decisions) == ["refused"] * len(day5),
    "and none of them can be acted on, for want of a target",
)

check(
    all(item["mode"] == "dry_run" for item in decisions),
    "all in dry run",
)


print("{} assertions passed".format(passed))

if failed:
    print("{} assertions failed".format(failed))
    raise SystemExit(1)
