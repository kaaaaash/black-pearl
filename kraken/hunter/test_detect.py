"""Hunter detector tests.

The Analyst has had a test suite since Day 4. The Hunter, which decides
what the Analyst is ever given to look at, had none. That gap let a
verb-only novelty check ship and quietly miss a real exec and a real
cluster-admin grant on a live cluster.

Fixtures here are captured audit data committed to this repository, not
hand-written examples. Invented fixtures have already manufactured a
passing test for a rule that could never fire in production once on this
project, and once was enough.

Usage:
    cd kraken && python3 -m hunter.test_detect
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from hunter.detect import analyse, correlate_source_ips, index_principals, resource_is_sensitive


KRAKEN = Path(__file__).resolve().parents[1]
BASELINE_FILE = KRAKEN / "baseline-day5.json"
WINDOW_FILE = KRAKEN / "window-day5-attack.json"

BUILDER = "arn:aws:iam::974066991644:user/black-pearl-builder"
EXEC_KEY = "pods/exec"
BINDING_KEY = "rbac.authorization.k8s.io/clusterrolebindings"

passed = 0
failed = 0


def check(condition: bool, label: str) -> None:
    global passed, failed

    if condition:
        passed += 1
        return

    failed += 1
    print("FAIL: " + label)


def window(minutes: int) -> dict[str, Any]:
    return {
        "minutes": minutes,
        "start": "",
        "end": "",
        "log_group": "test",
    }


def entry(
    name: str,
    count: int,
    verbs: dict[str, int],
    resources: dict[str, int] | None,
    infra: bool,
    full: bool = True,
) -> dict[str, Any]:
    """One principal record in the shape baseline.py writes."""
    record: dict[str, Any] = {
        "principal": name,
        "count": count,
        "infra": infra,
        "verbs": verbs,
        "source_ips": {},
        "response_codes": {"200": count},
    }

    if resources is not None:
        record["top_resources"] = resources

    if full:
        record["resources"] = resources

    return record


def document(
    minutes: int,
    principals: list[dict[str, Any]],
) -> dict[str, Any]:
    return {
        "window": window(minutes),
        "principals": principals,
    }


def resource_findings(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [row for row in rows if row["kind"] == "new_resource"]


# Resource keys arrive as group/resource/subresource, so matching has to
# work on the tail. A whole-string comparison misses every namespaced
# group, which is most of the things worth catching.

check(resource_is_sensitive(EXEC_KEY), "pods/exec is sensitive")
check(resource_is_sensitive("pods/attach"), "pods/attach is sensitive")
check(
    resource_is_sensitive(BINDING_KEY),
    "clusterrolebindings is sensitive despite the api group prefix",
)
check(resource_is_sensitive("secrets"), "secrets is sensitive")
check(
    resource_is_sensitive("serviceaccounts/token"),
    "token subresource is sensitive",
)
check(
    resource_is_sensitive(
        "admissionregistration.k8s.io/validatingwebhookconfigurations"
    ),
    "validating webhooks are sensitive",
)

check(not resource_is_sensitive("pods"), "plain pods is not sensitive")
check(not resource_is_sensitive("pods/log"), "reading logs is not sensitive")
check(
    not resource_is_sensitive("apps/deployments"),
    "deployments are not sensitive",
)
check(
    not resource_is_sensitive("nonresource:/healthz"),
    "health checks are not sensitive",
)
check(not resource_is_sensitive(""), "an empty key is not sensitive")


# The live attack. Two real attacker actions against a real cluster,
# compared against the baseline captured before them.

baseline = json.loads(BASELINE_FILE.read_text(encoding="utf-8"))
attack = json.loads(WINDOW_FILE.read_text(encoding="utf-8"))

live = analyse(baseline, attack)

live_resources = resource_findings(live)
live_keys = sorted(row["resource"] for row in live_resources)

check(
    len(live_resources) == 2,
    "the live attack raises exactly two resource findings",
)

check(
    live_keys == sorted([BINDING_KEY, EXEC_KEY]),
    "the two findings name exec and the clusterrolebinding",
)

check(
    all(row["principal"] == BUILDER for row in live_resources),
    "both are attributed to the human builder credential",
)

check(
    all(row["severity"] == "high" for row in live_resources),
    "resource novelty is high severity",
)

check(
    all("never seen in baseline" in row["detail"] for row in live_resources),
    "the detail says what was never seen",
)

check(
    all("verbs" in row for row in live_resources),
    "each finding carries the verbs used",
)

check(
    any(row["kind"] == "new_verb" for row in live),
    "the pre-existing verb check still fires",
)

exec_row = [row for row in live_resources if row["resource"] == EXEC_KEY][0]
binding_row = [
    row for row in live_resources if row["resource"] == BINDING_KEY
][0]

check(exec_row["count"] == 1, "one exec was recorded")
check(binding_row["count"] == 2, "two clusterrolebinding requests were recorded")

check(
    EXEC_KEY in exec_row["detail"],
    "the exec finding names the resource in its detail, "
    "which is what the Analyst rules read",
)


# Control plane principals are exempt. Their baselines are wide and are
# the ones top-N truncation damages, so claiming novelty against them
# produced eleven false positives on this very data.

infra_before = document(
    120,
    [
        entry(
            "system:kube-controller-manager",
            10,
            {"get": 10},
            {"pods": 10},
            True,
        )
    ],
)

infra_after = document(
    10,
    [
        entry(
            "system:kube-controller-manager",
            5,
            {"get": 5},
            {"secrets": 5},
            True,
        )
    ],
)

check(
    resource_findings(analyse(infra_before, infra_after)) == [],
    "no resource novelty is claimed against control plane identities",
)

human_before = document(
    120,
    [
        entry(
            BUILDER,
            10,
            {"get": 10},
            {"pods": 10},
            False,
        )
    ],
)

human_after = document(
    10,
    [
        entry(
            BUILDER,
            5,
            {"get": 5},
            {"secrets": 5},
            False,
        )
    ],
)

human_rows = resource_findings(analyse(human_before, human_after))

check(
    len(human_rows) == 1,
    "the same activity from a human credential is reported",
)

check(
    human_rows[0]["resource"] == "secrets",
    "and it names secrets",
)


# A baseline that never recorded resources means unknown, not
# never-touched. Reporting everything as new would be the same mistake
# denial_burst made when it read a missing record as a clean record.

blind_before = document(
    120,
    [
        entry(
            BUILDER,
            10,
            {"get": 10},
            None,
            False,
        )
    ],
)

blind_after = document(
    10,
    [
        entry(
            BUILDER,
            5,
            {"get": 5},
            {EXEC_KEY: 5},
            False,
        )
    ],
)

check(
    resource_findings(analyse(blind_before, blind_after)) == [],
    "a baseline with no resource record raises nothing",
)


# Baselines written before today carry only a truncated top_resources.
# The comparison has to keep working on them, because the Day 5 baseline
# can never be recaptured: its log group died with the cluster.

legacy_before = document(
    120,
    [
        entry(
            BUILDER,
            10,
            {"get": 10},
            {"pods": 10},
            False,
            full=False,
        )
    ],
)

legacy_after = document(
    10,
    [
        entry(
            BUILDER,
            5,
            {"get": 5},
            {"pods": 3, EXEC_KEY: 2},
            False,
            full=False,
        )
    ],
)

legacy_rows = resource_findings(analyse(legacy_before, legacy_after))

check(
    len(legacy_rows) == 1,
    "a truncated legacy baseline still catches exec",
)

check(
    legacy_rows[0]["resource"] == EXEC_KEY,
    "and names it correctly",
)


# The index prefers the full resource map over the truncated one, and
# carries the infrastructure flag through from the collector.

indexed = index_principals(
    document(
        60,
        [
            {
                "principal": BUILDER,
                "count": 3,
                "infra": False,
                "verbs": {"get": 3},
                "top_resources": {"pods": 1},
                "resources": {
                    "pods": 1,
                    "secrets": 2,
                },
                "source_ips": {},
                "response_codes": {},
            }
        ],
    )
)

profile = list(indexed.values())[0]

check(
    "secrets" in profile["resources"],
    "the full resource map is preferred over top_resources",
)

check(
    profile["resources"]["secrets"] == 2,
    "with its counts intact",
)

check(
    profile["infra"] is False,
    "the infrastructure flag is carried through",
)

infra_indexed = index_principals(
    document(
        60,
        [
            entry(
                "system:apiserver",
                4,
                {"get": 4},
                {"pods": 4},
                True,
            )
        ],
    )
)

check(
    list(infra_indexed.values())[0]["infra"] is True,
    "and is true for control plane identities",
)

# An address on its own is not an event. Corroboration decides.


OPERATOR = "arn:aws:iam::974066991644:user/black-pearl-builder"


def address_finding(principal, public=True):
    return {
        "severity": "high" if public else "medium",
        "kind": "new_source_ip",
        "principal": principal,
        "detail": (
            "requests from 1 address(es) not in baseline, "
            "{} public".format(1 if public else 0)
        ),
        "addresses": (
            ["203.0.113.9"] if public else ["10.0.1.51"]
        ),
        "public_addresses": (
            ["203.0.113.9"] if public else []
        ),
    }


def sensitive_finding(principal):
    return {
        "severity": "high",
        "kind": "new_resource",
        "principal": principal,
        "detail": "touched 'pods/exec' 1 times, never seen in baseline",
        "resource": "pods/exec",
        "count": 1,
    }


alone = correlate_source_ips([address_finding(OPERATOR)])[0]

check(
    alone["corroborated"] is False,
    "an operator's new address on its own is not corroborated",
)

check(
    alone["severity"] == "low",
    "and is demoted to low",
)

check(
    "public_addresses" not in alone,
    "and loses the field the analyst escalates on",
)

check(
    alone["public_addresses_uncorroborated"] == ["203.0.113.9"],
    "while the addresses themselves are still on the record",
)

check(
    alone["detail"].endswith(", uncorroborated"),
    "and the detail says so in words",
)


pair = correlate_source_ips(
    [
        address_finding(OPERATOR),
        sensitive_finding(OPERATOR),
    ]
)

corroborated_address = [
    item for item in pair
    if item["kind"] == "new_source_ip"
][0]

check(
    corroborated_address["corroborated"] is True,
    "the same address beside a sensitive resource is corroborated",
)

check(
    corroborated_address["severity"] == "high",
    "and keeps its severity",
)

check(
    corroborated_address["public_addresses"] == ["203.0.113.9"],
    "and keeps the field that escalates it",
)


crossed = correlate_source_ips(
    [
        address_finding(OPERATOR),
        sensitive_finding("system:apiserver"),
    ]
)

crossed_address = [
    item for item in crossed
    if item["kind"] == "new_source_ip"
][0]

check(
    crossed_address["corroborated"] is False,
    "corroboration does not carry across principals",
)


private = correlate_source_ips(
    [address_finding(OPERATOR, public=False)]
)[0]

check(
    "public_addresses_uncorroborated" not in private,
    "a private-only address gains no uncorroborated field",
)

check(
    private["detail"].endswith("0 public"),
    "and its detail is left alone",
)

check(
    len(correlate_source_ips([address_finding(OPERATOR)])) == 1,
    "nothing is ever dropped, only demoted",
)

# The Responder cannot act on a resource type. It needs a name.

OBJECT_BASE = {
    "window": {"minutes": 60},
    "principals": [
        {
            "principal": "arn:aws:iam::1:user/dev",
            "count": 5,
            "infra": False,
            "verbs": {"create": 1},
            "resources": {"pods": 5},
            "source_ips": {"10.0.0.1": 5},
            "response_codes": {"200": 5},
        }
    ],
}


def object_window(objects):
    entry = dict(OBJECT_BASE["principals"][0])
    entry["resources"] = {"pods": 5, "pods/exec": 2}
    entry["objects"] = objects
    return {
        "window": {"minutes": 10},
        "principals": [entry],
    }


def only_resource_finding(current):
    return [
        item
        for item in analyse(OBJECT_BASE, current)
        if item["kind"] == "new_resource"
    ][0]


named = only_resource_finding(
    object_window(
        {
            "pods/exec|default/web-1": 1,
            "pods/exec|default/api-2": 1,
            "pods|default/web-1": 3,
        }
    )
)

check(
    named["objects"] == ["default/api-2", "default/web-1"],
    "a new sensitive resource carries the objects it touched",
)

check(
    len(named["objects"]) == 2,
    "and never inherits a name recorded under a different resource key",
)

empty = only_resource_finding(object_window({}))

check(
    empty["objects"] == [],
    "a window that recorded no names yields an empty list",
)

legacy_window = object_window({})
del legacy_window["principals"][0]["objects"]

check(
    only_resource_finding(legacy_window)["objects"] == [],
    "a baseline predating object names still analyses",
)

rbac_window = object_window({"rbac.authorization.k8s.io/clusterrolebindings|cluster-scoped/bind-1": 1})
rbac_window["principals"][0]["resources"] = {BINDING_KEY: 1}
rbac_window["principals"][0]["granted_roles"] = {BINDING_KEY + "|cluster-admin": 1}
rbac_finding = only_resource_finding(rbac_window)
check(rbac_finding["granted_roles"] == ["cluster-admin"], "new RBAC binding findings preserve the granted role")
check("cluster-admin" in rbac_finding["detail"], "the granted role is visible to Analyst hard indicators")

print("{} assertions passed".format(passed))


if failed:
    print("{} assertions failed".format(failed))
    raise SystemExit(1)
