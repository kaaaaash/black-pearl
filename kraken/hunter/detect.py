"""
Hunter detector.

Compares a live window of Kubernetes API audit activity against a stored
baseline and reports what does not fit.

The baseline describes normal. This module decides what counts as a
departure from it, using rates measured from the cluster rather than
thresholds picked out of the air.

Usage:
    python -m hunter.detect --baseline baseline.json --minutes 30
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any

from .baseline import (
    SENSITIVE_RESOURCES,
    Baseline,
    iter_audit_events,
    log_group_for,
    make_client,
    resolve_audit_streams,
    resource_is_sensitive,
)


# Comparing rates on tiny numbers produces nonsense.
# Two events where the baseline saw one is a 100 percent increase
# and means nothing at all.
#
# Below this count a principal is reported on presence only,
# never on rate.

MIN_EVENTS_FOR_RATE = 20


# How far above the baseline rate is worth a look.
# Three is deliberately blunt. It will be tuned against observed
# behaviour rather than guessed at more precisely now.

RATE_MULTIPLIER = 3.0


# Denials have a measured background rate of roughly 1.3 per minute
# across the entire cluster, spread thinly over many principals.
#
# A single principal producing this many in one window is a different
# shape of event, not more of the same.

DENIAL_BURST_MIN = 10


# Rare and destructive.
#
# The first baseline recorded 14 deletes and 3 deletecollections
# across three hours, so any movement here is legible without statistics.

RARE_VERBS = (
    "delete",
    "deletecollection",
)
RARE_VERB_MIN = 5


SEVERITY_ORDER = {
    "high": 0,
    "medium": 1,
    "low": 2,
}


# Node principals embed the private IP of the machine, which is issued
# fresh on every cluster rebuild.
#
# Assumed-role session names carry a random suffix for the same reason.

NODE_PRINCIPAL = re.compile(
    r"^system:node:ip-[\d-]+\."
)

ASSUMED_ROLE = re.compile(
    r"^(arn:aws:sts::\d+:assumed-role/[^/]+/)(.+)$"
)

RANDOM_SUFFIX = re.compile(
    r"-[0-9a-f]{8,}$"
)


def normalise_principal(name: str) -> str:
    """
    Collapse identifiers that change every time the cluster is rebuilt.

    Without this the detector reports all three nodes as unknown
    principals within seconds of startup, every single run.

    A detector that cries wolf at its own infrastructure will be ignored,
    and an ignored detector is worse than none.
    """

    if NODE_PRINCIPAL.match(name):
        return "system:node:<node>"

    match = ASSUMED_ROLE.match(name)

    if match:
        prefix, session = match.groups()
        return prefix + RANDOM_SUFFIX.sub("", session)

    return name


def ip_signal_is_meaningful(principal: str) -> bool:
    """Decide whether a source address tells us anything about this caller."""

    if principal.startswith(("system:", "eks:")):
        return False

    if "assumed-role/AWSServiceRoleForAmazonEKS/" in principal:
        return False

    return True


# Kinds that turn a new address from a curiosity into corroborated evidence.
CORROBORATING_KINDS = (
    "new_resource",
    "new_verb",
    "rare_verb_spike",
    "denial_burst",
    "volume_spike",
)


def correlate_source_ips(findings: list) -> list:
    """Correlate unfamiliar source IPs with stronger novelty findings.

    An address on its own is not an event. Operators reconnect from
    hotels, phones and new networks, so an unfamiliar public address is
    a weak signal by itself.

    It becomes a strong one when the same principal also did something
    novel in the same window.

    Uncorroborated addresses keep their finding, so nothing is hidden,
    but they lose the public_addresses field that the Analyst escalates
    on and drop to low severity.
    """
    corroborated = {
        item["principal"]
        for item in findings
        if item["kind"] in CORROBORATING_KINDS
    }

    for item in findings:
        if item["kind"] != "new_source_ip":
            continue

        if item["principal"] in corroborated:
            item["corroborated"] = True
            continue

        item["corroborated"] = False
        item["severity"] = "low"

        addresses = item.pop("public_addresses", [])

        if addresses:
            item["public_addresses_uncorroborated"] = addresses
            item["detail"] = item["detail"] + ", uncorroborated"

    return findings


def is_public_address(address: str) -> bool:
    """Return True when the address is publicly routable."""

    try:
        return not ipaddress.ip_address(address).is_private
    except ValueError:
        return False
    

def index_principals(
    data: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    """Group a baseline document by normalised principal name."""

    indexed: dict[str, dict[str, Any]] = {}

    for entry in data.get("principals", []):
        key = normalise_principal(
            entry["principal"]
        )

        profile = indexed.setdefault(
            key,
            {
                "count": 0,
                "infra": False,
                "verbs": Counter(),
                "resources": Counter(),
                "objects": Counter(),
                "granted_roles": Counter(),
                "source_ips": Counter(),
                "response_codes": Counter(),
            },
        )

        profile["count"] += entry.get(
            "count",
            0,
        )
        if entry.get("infra"):
            profile["infra"] = True

        profile["verbs"].update(
            entry.get("verbs", {})
        )

        profile["resources"].update(entry.get("resources") or entry.get("top_resources", {}))

        profile["objects"].update(entry.get("objects", {}))
        profile["granted_roles"].update(entry.get("granted_roles", {}))

        profile["source_ips"].update(
            entry.get("source_ips", {})
        )

        profile["response_codes"].update(
            entry.get("response_codes", {})
        )

    return indexed


def per_minute(
    count: int,
    minutes: float,
) -> float:
    return count / minutes if minutes > 0 else 0.0


def finding(
    severity: str,
    kind: str,
    principal: str,
    detail: str,
    extra: Any,
) -> dict[str, Any]:
    record = {
        "severity": severity,
        "kind": kind,
        "principal": principal,
        "detail": detail,
    }

    record.update(extra)

    return record


def analyse(
    baseline: dict[str, Any],
    current: dict[str, Any],
) -> list[dict[str, Any]]:
    """
    Compare two baseline documents and return findings.

    Both arguments use the same schema, which is what makes this
    testable without touching CloudWatch: any two collection runs
    can be compared.
    """

    base_minutes = float(
        baseline.get("window", {}).get("minutes")
        or 1
    )

    curr_minutes = float(
        current.get("window", {}).get("minutes")
        or 1
    )

    known = index_principals(baseline)
    seen = index_principals(current)

    findings: list[dict[str, Any]] = []

    for name, profile in seen.items():
        prior = known.get(name)

        # Completely new principal.
        if prior is None:
            findings.append(
                finding(
                    "high",
                    "unknown_principal",
                    name,
                    "not present in baseline, {} events".format(
                        profile["count"]
                    ),
                    {
                        "count": profile["count"],
                        "verbs": sorted(
                            profile["verbs"]
                        ),
                    },
                )
            )

            # Everything below compares against a baseline this
            # principal does not have, so there is nothing further
            # to say about it.
            continue

        # New verbs.
        for verb in sorted(
            set(profile["verbs"])
            - set(prior["verbs"])
        ):
            severity = (
                "high"
                if verb in RARE_VERBS
                else "medium"
            )

            findings.append(
                finding(
                    severity,
                    "new_verb",
                    name,
                    "used '{}' {} times, "
                    "never seen in baseline".format(
                        verb,
                        profile["verbs"][verb],
                    ),
                    {
                        "verb": verb,
                        "count": profile["verbs"][verb],
                    },
                )
            )
        # A familiar verb against a resource this principal has never touched.
        # Exec and RBAC abuse both arrive as 'create', so verb novelty alone
        # cannot see them. An older baseline has no resource record at all,
        # which means unknown, not never-touched.
        prior_resources = prior.get("resources") or {}
        # Control plane components legitimately touch every resource type, and
        # their baselines are the ones top-N truncation hits hardest, so
        # resource novelty is only claimed for human and workload identities.
        eligible = bool(prior_resources) and not profile.get("infra")
        candidates = sorted(set(profile["resources"]) - set(prior_resources)) if eligible else []
        for resource in [item for item in candidates if resource_is_sensitive(item)]:
            examples = sorted(key.split("|", 1)[1] for key in profile["objects"] if key.split("|", 1)[0] == resource)
            granted_roles = sorted(key.split("|", 1)[1] for key in profile["granted_roles"] if key.split("|", 1)[0] == resource)
            detail = "touched '{}' {} times, never seen in baseline".format(resource, profile["resources"][resource])
            if granted_roles:
                detail += "; granted role(s): " + ", ".join(granted_roles[:5])
            findings.append(finding("high", "new_resource", name, detail, {"resource": resource, "count": profile["resources"][resource], "verbs": sorted(profile["verbs"]), "objects": examples[:5], "granted_roles": granted_roles[:5]}))

        # New source IPs.
        if ip_signal_is_meaningful(name):
            new_ips = sorted(
                set(profile["source_ips"])
                - set(prior["source_ips"])
            )

            public = [
                address
                for address in new_ips
                if is_public_address(address)
            ]

            if new_ips:
                findings.append(
                    finding(
                        "high" if public else "medium",
                        "new_source_ip",
                        name,
                        "requests from {} address(es) not in baseline, {} public".format(
                            len(new_ips),
                            len(public),
                        ),
                        {
                            "addresses": new_ips[:10],
                            "public_addresses": public[:10],
                        },
                    )
                )

        # 403 denial burst.
        denials = profile["response_codes"].get(
            "403",
            0,
        )

        if denials >= DENIAL_BURST_MIN:
            prior_rate = per_minute(
                prior["response_codes"].get(
                    "403",
                    0,
                ),
                base_minutes,
            )

            curr_rate = per_minute(
                denials,
                curr_minutes,
            )

            if (
                prior_rate == 0
                or curr_rate
                >= prior_rate * RATE_MULTIPLIER
            ):
                findings.append(
                    finding(
                        "high",
                        "denial_burst",
                        name,
                        "{} denials at {:.1f}/min "
                        "against baseline {:.2f}/min".format(
                            denials,
                            curr_rate,
                            prior_rate,
                        ),
                        {
                            "denials": denials,
                            "rate": round(
                                curr_rate,
                                2,
                            ),
                            "baseline_rate": round(
                                prior_rate,
                                2,
                            ),
                        },
                    )
                )

        # Rare verb spikes.
        for verb in RARE_VERBS:
            count = profile["verbs"].get(
                verb,
                0,
            )

            if count < RARE_VERB_MIN:
                continue

            prior_rate = per_minute(
                prior["verbs"].get(
                    verb,
                    0,
                ),
                base_minutes,
            )

            curr_rate = per_minute(
                count,
                curr_minutes,
            )

            if (
                prior_rate > 0
                and curr_rate
                >= prior_rate * RATE_MULTIPLIER
            ):
                findings.append(
                    finding(
                        "high",
                        "rare_verb_spike",
                        name,
                        "'{}' at {:.2f}/min "
                        "against baseline {:.3f}/min".format(
                            verb,
                            curr_rate,
                            prior_rate,
                        ),
                        {
                            "verb": verb,
                            "count": count,
                        },
                    )
                )

        # Overall volume spike.
        if profile["count"] >= MIN_EVENTS_FOR_RATE:
            prior_rate = per_minute(
                prior["count"],
                base_minutes,
            )

            curr_rate = per_minute(
                profile["count"],
                curr_minutes,
            )

            if (
                prior_rate > 0
                and curr_rate
                >= prior_rate * RATE_MULTIPLIER
            ):
                findings.append(
                    finding(
                        "medium",
                        "volume_spike",
                        name,
                        "{:.1f} events/min "
                        "against baseline {:.1f}/min".format(
                            curr_rate,
                            prior_rate,
                        ),
                        {
                            "rate": round(
                                curr_rate,
                                2,
                            ),
                            "baseline_rate": round(
                                prior_rate,
                                2,
                            ),
                        },
                    )
                )

    findings = correlate_source_ips(findings)

    findings.sort(
        key=lambda item: (
            SEVERITY_ORDER[item["severity"]],
            item["principal"],
        )
    )

    return findings


def print_report(
    findings: list[dict[str, Any]],
    baseline: dict[str, Any],
    current: dict[str, Any],
) -> None:
    print(
        "baseline   {} min, {} events".format(
            baseline["window"]["minutes"],
            baseline["events_counted"],
        )
    )

    print(
        "window     {} min, {} events".format(
            current["window"]["minutes"],
            current["events_counted"],
        )
    )

    counts = Counter(
        item["severity"]
        for item in findings
    )

    print(
        "findings   {} (high {}, medium {}, low {})".format(
            len(findings),
            counts["high"],
            counts["medium"],
            counts["low"],
        )
    )

    if not findings:
        print("\nnothing outside the baseline.")
        return

    current_severity = None

    for item in findings:
        if item["severity"] != current_severity:
            current_severity = item["severity"]

            print(
                "\n[{}]".format(
                    current_severity.upper()
                )
            )

        print(
            "  {}".format(
                item["kind"]
            )
        )

        print(
            "    principal: {}".format(
                item["principal"]
            )
        )

        print(
            "    {}".format(
                item["detail"]
            )
        )
        verbs = item.get("verbs") or []

        if verbs:
            print(
                "    verbs: {}".format(
                    ", ".join(sorted(verbs))
                )
            )
    


def collect_window(
    cluster: str,
    region: str,
    minutes: int,
) -> dict[str, Any]:

    client = make_client(region)

    log_group = log_group_for(cluster)

    end = datetime.now(timezone.utc)

    start = end - timedelta(
        minutes=minutes
    )

    streams = resolve_audit_streams(
        client,
        log_group,
    )

    if not streams:
        raise RuntimeError(
            "no audit streams found in {}".format(
                log_group
            )
        )

    collector = Baseline()

    for event in iter_audit_events(
        client,
        log_group,
        int(start.timestamp() * 1000),
        int(end.timestamp() * 1000),
    ):
        collector.add(event)

    window = {
        "minutes": minutes,
        "start": start.isoformat(),
        "end": end.isoformat(),
        "log_group": log_group,
        "streams": streams,
    }

    return collector.to_dict(
        window,
        25,
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Compare live activity against a baseline."
        )
    )

    parser.add_argument(
        "--baseline",
        default="baseline.json",
    )

    parser.add_argument(
        "--minutes",
        type=int,
        default=30,
    )

    parser.add_argument(
        "--cluster",
        default="black-pearl",
    )

    parser.add_argument(
        "--region",
        default="ap-south-1",
    )

    parser.add_argument(
        "--out",
        default="findings.json",
    )

    parser.add_argument(
        "--fail-on-findings",
        action="store_true",
        help=(
            "exit non-zero when any high severity "
            "finding is present"
        ),
    )

    args = parser.parse_args()

    try:
        with open(
            args.baseline,
            encoding="utf-8",
        ) as handle:
            baseline = json.load(handle)

    except FileNotFoundError:
        print(
            "baseline not found at {}. "
            "Run 'python -m hunter.baseline' first.".format(
                args.baseline
            ),
            file=sys.stderr,
        )

        return 1

    if not baseline.get("principals"):
        print(
            "baseline contains no principals, "
            "nothing to compare against.",
            file=sys.stderr,
        )

        return 1

    try:
        current = collect_window(
            args.cluster,
            args.region,
            args.minutes,
        )

    except RuntimeError as exc:
        print(
            str(exc),
            file=sys.stderr,
        )

        return 2

    findings = analyse(
        baseline,
        current,
    )

    with open(
        args.out,
        "w",
        encoding="utf-8",
    ) as handle:
        json.dump(
            {
                "generated_at": datetime.now(
                    timezone.utc
                ).isoformat(),
                "baseline_window": baseline["window"],
                "current_window": current["window"],
                "findings": findings,
            },
            handle,
            indent=2,
            sort_keys=True,
        )

    print_report(
        findings,
        baseline,
        current,
    )

    print(
        "wrote {}".format(
            args.out
        )
    )

    if (
        args.fail_on_findings
        and any(
            item["severity"] == "high"
            for item in findings
        )
    ):
        return 3

    return 0


if __name__ == "__main__":
    sys.exit(main())
