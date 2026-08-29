"""Checks on the rule layer's authority to act without the model."""

import json
from pathlib import Path

from policy import (
    ACTIONABLE,
    AUTHORITY_RESOURCES,
    MUTATING_VERBS,
    authority_note,
    mutating_verbs,
    override_for,
    principal_is_infrastructure,
    reason_for_resource,
    resource_tail,
)

KRAKEN = Path(__file__).resolve().parent.parent
FINDINGS = KRAKEN / "findings-day6-attack.json"

BINDING = "rbac.authorization.k8s.io/clusterrolebindings"

passed = 0


def check(condition, message):
    global passed

    if not condition:
        raise AssertionError(message)

    passed += 1


def finding(**overrides):
    base = {
        "resource": BINDING,
        "verbs": ["create", "get", "list"],
        "principal": "arn:aws:iam::1:user/dev",
    }
    base.update(overrides)
    return base


# The lists are literal, because a computed security list lost a capability once.

check(
    isinstance(AUTHORITY_RESOURCES, tuple),
    "the authority list must be a tuple",
)

check(
    len(AUTHORITY_RESOURCES) == 4,
    "the authority list must hold exactly four entries",
)

check(
    all(isinstance(pair, tuple) and len(pair) == 2 for pair in AUTHORITY_RESOURCES),
    "each authority entry is a needle and a reason",
)

check(
    isinstance(MUTATING_VERBS, tuple),
    "the mutating verb list must be a tuple",
)

check(
    "get" not in MUTATING_VERBS,
    "reading is not mutating",
)

check(
    "create" in MUTATING_VERBS,
    "creating is mutating",
)


# Resource matching, including the guard that got dropped once before.

check(
    resource_tail(BINDING) == "clusterrolebindings",
    "the tail of a grouped resource is its last segment",
)

check(
    resource_tail("clusterrolebindings") == "clusterrolebindings",
    "a bare resource name is its own tail",
)

check(
    resource_tail("///") == "",
    "a resource of only separators has no tail",
)

check(
    resource_tail(None) == "",
    "a missing resource has no tail",
)

check(
    reason_for_resource(BINDING) is not None,
    "a cluster role binding is grounds to act",
)

check(
    reason_for_resource("pods/exec") is None,
    "exec is handled by the existing rules, not by this one",
)

check(
    reason_for_resource("configmaps") is None,
    "an ordinary resource is not grounds to act",
)


# Verbs arrive as a list from the detector and as a count map from a baseline.

check(
    mutating_verbs(["create", "get", "list"]) == ["create"],
    "a verb list is filtered to the mutating ones",
)

check(
    mutating_verbs({"create": 2, "get": 16}) == ["create"],
    "a verb count map is filtered the same way",
)

check(
    mutating_verbs(["get", "list", "watch"]) == [],
    "reading only is not mutating",
)

check(
    mutating_verbs(None) == [],
    "a missing verb set is not mutating",
)


# The decision itself.

check(
    override_for(finding(), False) is not None,
    "a human creating a cluster role binding is grounds to act",
)

check(
    override_for(finding(), True) is None,
    "infrastructure doing the same thing is not",
)

check(
    override_for(finding(verbs=["get", "list"]), False) is None,
    "reading role bindings is not a grant",
)

check(
    override_for(finding(resource="configmaps"), False) is None,
    "an ordinary resource is not grounds to act",
)

check(
    override_for(finding(resource=None), False) is None,
    "a finding with no resource is not grounds to act",
)

check(
    override_for(finding(verbs=[]), False) is None,
    "a finding with no verbs is not grounds to act",
)


# The note that goes into the record has to name what the model thought.

note = authority_note(
    override_for(finding(), False),
    "needs_review",
)

check(
    "needs_review" in note,
    "the note records the model's own assessment",
)

check(
    "create" in note,
    "the note records the verb that triggered it",
)

check(
    "cluster wide role binding" in note,
    "the note records the grounds",
)

check(
    "unknown" in authority_note(
        override_for(finding(), False),
        None,
    ),
    "a missing model assessment is recorded as unknown",
)


# The real Day 6 evidence, not a hand written imitation of it.

recorded = json.loads(FINDINGS.read_text())
bindings = [
    item
    for item in recorded
    if item.get("resource") == BINDING
]

execs = [
    item
    for item in recorded
    if item.get("resource") == "pods/exec"
]

check(
    len(bindings) == 1,
    "the Day 6 findings contain one role binding finding",
)

check(
    "cluster-admin" not in json.dumps(bindings[0]),
    "the Day 6 finding does not name the role that was granted, which is why this module exists",
)

check(
    override_for(bindings[0], False) is not None,
    "the escalation that went uncontained on Day 6 is now grounds to act",
)

check(
    len(execs) == 1,
    "the Day 6 findings contain one exec finding",
)

check(
    override_for(execs[0], False) is None,
    "the exec finding is left to the existing rules",
)

# The infrastructure predicate, checked against a real committed baseline rather
# than against my idea of what those identities look like.

check(principal_is_infrastructure("system:kube-controller-manager") is True, "a system identity is infrastructure")
check(principal_is_infrastructure("eks:cloud-controller-manager") is True, "an eks identity is infrastructure")
check(principal_is_infrastructure("arn:aws:sts::1:assumed-role/AWSServiceRoleForAmazonEKS/x") is False, "a role is not exempted from containment because of what it is called")
check(principal_is_infrastructure("arn:aws:iam::974066991644:user/black-pearl-builder") is False, "the builder credential is not infrastructure")
check(principal_is_infrastructure("") is False, "an unnamed identity is not infrastructure")
check(principal_is_infrastructure(None) is False, "a missing identity is not infrastructure")

BASELINE = KRAKEN / "baseline-day6.json"
recorded_baseline = json.loads(BASELINE.read_text())
entries = recorded_baseline["principals"]

check(len(entries) > 20, "the Day 6 baseline records a useful number of identities")

disagreements = [str(entry.get("principal")) for entry in entries if bool(entry.get("infra")) != principal_is_infrastructure(entry.get("principal"))]

check(disagreements == [], "this predicate must agree with the detector's own infra flags, disagreed on: " + ", ".join(disagreements))

# And the decision stands on its own when the caller supplies no flag.

check(override_for(finding()) is not None, "a finding with no flag supplied is judged from its principal")
check(override_for(finding(principal="system:kube-controller-manager")) is None, "the control plane changing role bindings is its own business")
check(override_for(bindings[0]) is not None, "the Day 6 escalation is actionable without a flag being passed in")

print("{} assertions passed".format(passed))