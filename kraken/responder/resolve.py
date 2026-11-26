"""Rung two of the target ladder: ask the audit log who was touched.

A finding names its objects when the Hunter saw them in the window it
collected. That is rung one and it is free. When a finding names no object,
this module goes back to CloudWatch at response time and asks which objects
that principal actually touched with that resource.

The logic and the network are deliberately separated. resolve_from_events is
pure and takes any iterable of audit events, so every rule below is tested
offline for nothing. fetch_events is a shim thin enough that there is nowhere
in it for a bug to hide.

Nothing here is called unless a verdict needs it. A CloudWatch query costs
money and thirty seconds, and most findings arrive with their targets already
attached.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable, Iterator

from hunter.baseline import (
    COUNTED_STAGE,
    iter_audit_events,
    log_group_for,
    make_client,
    object_identity,
    resolve_audit_streams,
    resource_key,
)
from hunter.detect import normalise_principal

MAX_RESOLVED_TARGETS = 5


def resolve_from_events(
    events: Iterable[dict[str, Any]],
    principal: str,
    resource: str,
    limit: int = MAX_RESOLVED_TARGETS,
) -> list[str]:
    """Return the objects this principal touched with this resource.

    Principals are compared after normalisation. The Hunter rewrites node
    identities into a stable form, so matching the raw username would resolve
    nothing for exactly the credentials most worth chasing.
    """

    wanted = normalise_principal(principal)

    names: set[str] = set()

    for event in events:
        if event.get("stage") != COUNTED_STAGE:
            continue

        username = (event.get("user") or {}).get("username")

        if not username:
            continue

        if username != principal and normalise_principal(username) != wanted:
            continue

        if resource_key(event) != resource:
            continue

        identity = object_identity(event)

        if identity:
            names.add(identity)

    return sorted(names)[:limit]


def resolve_access_key_id(
    events: Iterable[dict[str, Any]],
    principal: str,
    resource: str,
) -> str | None:
    """Return one unambiguous long-term key ID from matching audit events.

    Kubernetes audit events may omit authenticator metadata. A key is only
    returned when every matching counted event contains exactly one identical
    ID; partial or mixed metadata must not select a credential by guesswork.
    The planner separately rejects temporary credentials and non-user ARNs.
    """
    wanted = normalise_principal(principal)
    key_ids: set[str] = set()
    matching_events = 0

    for event in events:
        if event.get("stage") != COUNTED_STAGE:
            continue

        user = event.get("user") or {}
        username = user.get("username")
        if not username or (
            username != principal
            and normalise_principal(username) != wanted
        ):
            continue
        if resource_key(event) != resource:
            continue

        matching_events += 1
        extra = user.get("extra") or {}
        raw = extra.get("accessKeyId") or extra.get("accesskeyid")
        values = raw if isinstance(raw, list) else [raw]
        values = {value for value in values if isinstance(value, str) and value}
        if len(values) != 1:
            return None
        key_ids.update(values)
        if len(key_ids) > 1:
            return None

    if matching_events == 0 or len(key_ids) != 1:
        return None
    return next(iter(key_ids))


def fetch_events(cluster: str, region: str, minutes: int) -> Iterator[dict[str, Any]]:
    """Stream audit events for the last N minutes. Network only, no logic."""

    client = make_client(region)

    log_group = log_group_for(cluster)

    end = datetime.now(timezone.utc)
    start = end - timedelta(minutes=minutes)

    streams = resolve_audit_streams(client, log_group)

    if not streams:
        raise RuntimeError("no audit streams found in {}".format(log_group))

    return iter_audit_events(
        client,
        log_group,
        int(start.timestamp() * 1000),
        int(end.timestamp() * 1000),
    )


def needs_resolution(verdict: dict[str, Any]) -> bool:
    """Only actionable verdicts that name a resource but no object."""

    if verdict.get("assessment") != "likely_malicious":
        return False

    if not verdict.get("resource"):
        return False

    return not (verdict.get("objects") or [])


def enrich(
    verdicts: list[dict[str, Any]],
    cluster: str,
    region: str,
    minutes: int,
    fetch: Callable[[str, str, int], Iterable[dict[str, Any]]] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Fill in targets from the audit log, marking which rung supplied them.

    Returns new verdicts and a small report. Verdicts that already carry a
    target are returned untouched, and if nothing needs resolution the audit
    log is never queried.
    """

    pending = [verdict for verdict in verdicts if needs_resolution(verdict)]

    stats = {
        "attempted": len(pending),
        "resolved": 0,
        "credentials_resolved": 0,
        "events_read": 0,
    }

    if not pending:
        return list(verdicts), stats

    events = list((fetch or fetch_events)(cluster, region, minutes))

    stats["events_read"] = len(events)

    enriched: list[dict[str, Any]] = []

    for verdict in verdicts:
        if not needs_resolution(verdict):
            enriched.append(verdict)
            continue

        found = resolve_from_events(
            events,
            verdict.get("principal") or "",
            verdict["resource"],
        )

        if not found:
            access_key_id = resolve_access_key_id(
                events,
                verdict.get("principal") or "",
                verdict["resource"],
            )
            if access_key_id is None:
                enriched.append(verdict)
                continue

            updated = dict(verdict)
            updated["access_key_id"] = access_key_id
            updated["credential_source"] = "audit_log"
            enriched.append(updated)
            stats["credentials_resolved"] += 1
            continue

        updated = dict(verdict)
        updated["objects"] = found
        updated["target_source"] = "audit_log"

        enriched.append(updated)
        stats["resolved"] += 1

    return enriched, stats
