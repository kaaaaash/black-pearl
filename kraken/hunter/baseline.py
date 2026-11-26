"""
Hunter baseline collector.

Reads the Kubernetes API server audit log from CloudWatch and builds a
profile of normal control plane activity: which principals talk to the
cluster, what they do, to which resources, and how often.

This is deliberately not a detector. Anomaly scoring is only meaningful
once there is a trustworthy description of normal to compare against, so
this stage does nothing but describe.

Usage:
    python -m hunter.baseline --minutes 60 --out baseline.json
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Iterator

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError, NoCredentialsError


# The audit stream name ends in a hash tied to the cluster instance, and it
# changes every time the cluster is rebuilt. Always discover by prefix.
#
# A hardcoded name fails silently, which is the worst failure mode here:
# "no events" is indistinguishable from "a quiet cluster".

AUDIT_STREAM_PREFIX = "kube-apiserver-audit"

# The API server emits an event at several stages of each request.
# Counting every stage inflates all totals, so only completed requests
# are counted.

COUNTED_STAGE = "ResponseComplete"

# Principals with these prefixes are the cluster's own controllers rather
# than people or external tools. They are the overwhelming majority of
# traffic and are tracked separately so they cannot drown out the rest.

INFRA_PRINCIPAL_PREFIXES = ("system:", "eks:")

# Resources where a single access is worth a person's attention.
# Object names are recorded only for these, so the Responder has
# something to act on without the collector carrying a name for every
# lease renewal in the cluster.

SENSITIVE_RESOURCES = (
    "pods/exec",
    "pods/attach",
    "pods/portforward",
    "secrets",
    "serviceaccounts",
    "serviceaccounts/token",
    "clusterrolebindings",
    "rolebindings",
    "clusterroles",
    "roles",
    "validatingwebhookconfigurations",
    "mutatingwebhookconfigurations",
)


def resource_is_sensitive(key: str) -> bool:
    """Match on the tail of a resource key.

    Keys are group/resource/subresource, so
    rbac.authorization.k8s.io/clusterrolebindings only matches on its
    last segment. Dropping the tail match is how the RBAC catch disappears.
    """
    parts = [segment for segment in key.split("/") if segment]

    if not parts:
        return False

    return (
        "/".join(parts[-2:]) in SENSITIVE_RESOURCES
        or parts[-1] in SENSITIVE_RESOURCES
    )


def log_group_for(cluster_name: str) -> str:
    return f"/aws/eks/{cluster_name}/cluster"


def make_client(region: str):
    # Audit logs arrive in bursts and CloudWatch throttles reads,
    # so retries are not optional.
    config = Config(
        retries={
            "max_attempts": 6,
            "mode": "standard",
        }
    )

    return boto3.client(
        "logs",
        region_name=region,
        config=config,
    )


def resolve_audit_streams(client, log_group: str) -> list[str]:
    paginator = client.get_paginator("describe_log_streams")

    names: list[str] = []

    for page in paginator.paginate(
        logGroupName=log_group,
        logStreamNamePrefix=AUDIT_STREAM_PREFIX,
    ):
        for stream in page.get("logStreams", []):
            names.append(stream["logStreamName"])

    return names


def iter_audit_events(
    client,
    log_group: str,
    start_ms: int,
    end_ms: int,
) -> Iterator[dict[str, Any]]:
    paginator = client.get_paginator("filter_log_events")

    pages = paginator.paginate(
        logGroupName=log_group,
        logStreamNamePrefix=AUDIT_STREAM_PREFIX,
        startTime=start_ms,
        endTime=end_ms,
    )

    for page in pages:
        for event in page.get("events", []):
            raw = event.get("message", "")

            try:
                yield json.loads(raw)
            except json.JSONDecodeError:
                # A truncated or partial line is not worth failing the run.
                continue


def short_user_agent(agent: str) -> str:
    """
    Example:
        kubectl/v1.36.0 (linux/amd64) kubernetes/abc123
    becomes:
        kubectl
    """
    if not agent:
        return "unknown"

    return agent.split("/", 1)[0].strip() or "unknown"


def resource_key(event: dict[str, Any]) -> str:
    object_ref = event.get("objectRef") or {}
    resource = object_ref.get("resource")
    if resource:
        group = object_ref.get("apiGroup")
        subresource = object_ref.get("subresource")
        key = f"{group}/{resource}" if group else resource
        if subresource:
            key = f"{key}/{subresource}"
        return key

    # Requests to endpoints such as /healthz, /version and /openapi/v2 carry
    # no objectRef because they do not target a Kubernetes object. They are a
    # large share of all traffic, so binning them as "unknown" hides both
    # their volume and their intent. Discovery endpoints in particular are
    # what reconnaissance tooling reads first.
    uri = (event.get("requestURI") or "").split("?", 1)[0]
    parts = [segment for segment in uri.split("/") if segment][:2]
    if not parts:
        return "unknown"
    return "nonresource:/" + "/".join(parts)

def object_identity(event: dict[str, Any]) -> str | None:
    """Namespace and name of the object an event touched, when it names one.

    List and watch calls address a collection rather than an object, so they
    return None. The Responder needs a name to act on, and inventing one is
    worse than admitting we do not have it.
    """

    object_ref = event.get("objectRef") or {}
    name = object_ref.get("name")

    if not name:
        return None

    namespace = object_ref.get("namespace") or "cluster-scoped"
    return f"{namespace}/{name}"

def is_infra_principal(username: str) -> bool:
    return username.startswith(INFRA_PRINCIPAL_PREFIXES)


class Baseline:
    def __init__(self) -> None:
        self.seen = 0
        self.counted = 0

        self.verbs: Counter[str] = Counter()
        self.resources: Counter[str] = Counter()
        self.namespaces: Counter[str] = Counter()
        self.response_codes: Counter[str] = Counter()

        self.principals: dict[str, dict[str, Any]] = defaultdict(
            lambda: {
                "count": 0,
                "verbs": Counter(),
                "resources": Counter(),
                "objects": Counter(),
                "granted_roles": Counter(),
                "namespaces": Counter(),
                "source_ips": Counter(),
                "response_codes": Counter(),
                "user_agents": Counter(),
            }
        )

    def add(self, event: dict[str, Any]) -> None:
        self.seen += 1

        # Only count completed requests.
        if event.get("stage") != COUNTED_STAGE:
            return

        self.counted += 1

        username = (
            (event.get("user") or {}).get("username")
            or "unknown"
        )

        verb = event.get("verb") or "unknown"

        object_ref = event.get("objectRef") or {}

        namespace = (
            object_ref.get("namespace")
            or "cluster-scoped"
        )

        resource = resource_key(event)

        code = str(
            (event.get("responseStatus") or {}).get(
                "code",
                "unknown",
            )
        )

        source_ips = event.get("sourceIPs") or ["unknown"]

        agent = short_user_agent(
            event.get("userAgent", "")
        )

        # Global counters.
        self.verbs[verb] += 1
        self.resources[resource] += 1
        self.namespaces[namespace] += 1
        self.response_codes[code] += 1

        # Per-principal profile.
        profile = self.principals[username]

        profile["count"] += 1
        profile["verbs"][verb] += 1
        profile["resources"][resource] += 1
        profile["namespaces"][namespace] += 1
        profile["source_ips"][source_ips[0]] += 1
        profile["response_codes"][code] += 1
        profile["user_agents"][agent] += 1

        # Object names, but only where a name is worth keeping. The Responder
        # needs something concrete to point at. A name recorded for every lease
        # renewal would swell the baseline for no benefit, and list or watch
        # calls address a collection rather than an object, so they name nothing.
        if resource_is_sensitive(resource):
            identity = object_identity(event)

            if identity:
                profile["objects"][f"{resource}|{identity}"] += 1

        # Preserve the role named in RBAC binding create/update bodies. EKS
        # RequestResponse audit events include requestObject for these APIs;
        # absent or malformed bodies simply provide no role evidence.
        if object_ref.get("resource") in ("rolebindings", "clusterrolebindings"):
            role_ref = (event.get("requestObject") or {}).get("roleRef") or {}
            role_name = role_ref.get("name")
            if isinstance(role_name, str) and role_name.strip():
                profile["granted_roles"][f"{resource}|{role_name.strip()}"] += 1

    def to_dict(
        self,
        window: dict[str, Any],
        top: int,
    ) -> dict[str, Any]:

        def principal_out(name: str) -> dict[str, Any]:
            p = self.principals[name]
            return {
                "principal": name,
                "count": p["count"],
                "infra": is_infra_principal(name),
                "verbs": dict(
                    p["verbs"].most_common()
                ),
                "top_resources": dict(
                    p["resources"].most_common(top)
                ),
                                "resources": dict(
                    p["resources"].most_common()
                ),
                "objects": dict(
                    p["objects"].most_common(top)
                ),
                "granted_roles": dict(p["granted_roles"].most_common(top)),
                "namespaces": dict(
                    p["namespaces"].most_common(top)
                ),
                "source_ips": dict(
                    p["source_ips"].most_common(top)
                ),
                "response_codes": dict(
                    p["response_codes"].most_common()
                ),
                "user_agents": dict(
                    p["user_agents"].most_common(top)
                ),
            }

        ordered = sorted(
            self.principals,
            key=lambda n: self.principals[n]["count"],
            reverse=True,
        )

        return {
            "generated_at": datetime.now(
                timezone.utc
            ).isoformat(),

            "window": window,

            "events_read": self.seen,
            "events_counted": self.counted,
            "distinct_principals": len(self.principals),

            "totals": {
                "verbs": dict(
                    self.verbs.most_common()
                ),
                "top_resources": dict(
                    self.resources.most_common(top)
                ),
                "namespaces": dict(
                    self.namespaces.most_common(top)
                ),
                "response_codes": dict(
                    self.response_codes.most_common()
                ),
            },

            "principals": [
                principal_out(name)
                for name in ordered
            ],
        }


def print_summary(
    data: dict[str, Any],
    top: int,
) -> None:

    window = data["window"]

    print(
        f"window            "
        f"{window['minutes']} minutes ending {window['end']}"
    )

    print(
        f"events read       "
        f"{data['events_read']}"
    )

    print(
        f"events counted    "
        f"{data['events_counted']} "
        f"(stage={COUNTED_STAGE})"
    )

    print(
        f"principals        "
        f"{data['distinct_principals']}"
    )

    print("\nverbs")

    for verb, count in list(
        data["totals"]["verbs"].items()
    )[:top]:
        print(f"  {count:>7}  {verb}")

    print("\ntop resources")

    for resource, count in list(
        data["totals"]["top_resources"].items()
    )[:top]:
        print(f"  {count:>7}  {resource}")

    print("\nresponse codes")

    for code, count in data["totals"]["response_codes"].items():
        print(f"  {count:>7}  {code}")

    infra = [
        p
        for p in data["principals"]
        if p["infra"]
    ]

    other = [
        p
        for p in data["principals"]
        if not p["infra"]
    ]

    print(
        f"\nnon-infrastructure principals "
        f"({len(other)})"
    )

    if not other:
        print("  none seen in this window")

    for p in other[:top]:
        agents = ", ".join(
            p["user_agents"]
        ) or "unknown"

        print(
            f"  {p['count']:>7}  "
            f"{p['principal']}  "
            f"[{agents}]"
        )

    print(
        f"\ninfrastructure principals "
        f"({len(infra)})"
    )

    for p in infra[:top]:
        print(
            f"  {p['count']:>7}  "
            f"{p['principal']}"
        )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build a control plane baseline."
    )

    parser.add_argument(
        "--minutes",
        type=int,
        default=60,
    )

    parser.add_argument(
        "--cluster",
        default=os.environ.get(
            "CLUSTER_NAME",
            "black-pearl",
        ),
    )

    parser.add_argument(
        "--region",
        default=os.environ.get(
            "AWS_REGION",
            "ap-south-1",
        ),
    )

    parser.add_argument(
        "--out",
        default="baseline.json",
    )

    parser.add_argument(
        "--top",
        type=int,
        default=15,
    )

    args = parser.parse_args()

    if args.minutes <= 0:
        print(
            "--minutes must be greater than 0.",
            file=sys.stderr,
        )
        return 2

    if args.top <= 0:
        print(
            "--top must be greater than 0.",
            file=sys.stderr,
        )
        return 2

    log_group = log_group_for(args.cluster)

    client = make_client(args.region)

    end = datetime.now(timezone.utc)
    start = end - timedelta(
        minutes=args.minutes
    )

    window = {
        "minutes": args.minutes,
        "start": start.isoformat(),
        "end": end.isoformat(),
        "log_group": log_group,
    }

    try:
        streams = resolve_audit_streams(
            client,
            log_group,
        )

        if not streams:
            print(
                f"no streams matching "
                f"'{AUDIT_STREAM_PREFIX}' "
                f"in {log_group}.\n"
                "Audit logging may be disabled, "
                "or the cluster was rebuilt and "
                "has not written an audit event yet.",
                file=sys.stderr,
            )
            return 2

        window["streams"] = streams

        baseline = Baseline()

        for event in iter_audit_events(
            client,
            log_group,
            int(start.timestamp() * 1000),
            int(end.timestamp() * 1000),
        ):
            baseline.add(event)

    except NoCredentialsError:
        print(
            "no AWS credentials found.",
            file=sys.stderr,
        )
        return 1

    except ClientError as exc:
        print(
            f"CloudWatch request failed: {exc}",
            file=sys.stderr,
        )
        return 1

    data = baseline.to_dict(
        window,
        args.top,
    )

    with open(
        args.out,
        "w",
        encoding="utf-8",
    ) as handle:
        json.dump(
            data,
            handle,
            indent=2,
            sort_keys=True,
        )

    print_summary(
        data,
        args.top,
    )

    print(f"\nwrote {args.out}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
