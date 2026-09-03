"""Turn verdicts into proposed containment, or into a written refusal.

This module decides what should happen. It never makes anything happen.

Three rules shape everything here. Only likely_malicious is ever acted on,
because acting on needs_review would make the Analyst's taxonomy a lie.

Every verdict produces a decision, so a refusal is as much a record as an
action. And nothing is planned against an object we cannot name, because a
containment tool that guesses at its target is worse than one that does
nothing.
"""

from __future__ import annotations

from typing import Any


MODES = ("dry_run", "execute")

ACTIONABLE_ASSESSMENT = "likely_malicious"

OUTCOME_PLANNED = "planned"
OUTCOME_REFUSED = "refused"


# Namespaces the Responder may never touch. Containing the control plane or
# the security tooling is how an incident becomes an outage.
PROTECTED_NAMESPACES = (
    "kube-system",
    "kube-public",
    "kube-node-lease",
    "falco",
)


# The complete set of things this tool is allowed to do. Four actions, chosen
# because each is reversible by hand within a minute.
RESOURCE_ACTIONS = {
    "pods/exec": "label_pod_quarantined",
    "pods/attach": "label_pod_quarantined",
    "pods/portforward": "label_pod_quarantined",
    "clusterrolebindings": "revoke_cluster_role_binding",
    "rolebindings": "revoke_cluster_role_binding",
}


# A cap on how much one run may propose. The Responder must not be a better
# weapon than the attack it is answering.
MAX_TARGETS = 10


def action_for(resource: Any) -> str | None:
    """Map a resource key to an action, matching on the tail of the key."""

    parts = [
        segment
        for segment in str(resource or "").split("/")
        if segment
    ]

    if not parts:
        return None

    return (
        RESOURCE_ACTIONS.get("/".join(parts[-2:]))
        or RESOURCE_ACTIONS.get(parts[-1])
    )


def split_target(target: Any) -> tuple[str, str]:
    """Split a namespace/name target.

    Cluster-scoped objects carry no namespace.
    """

    text = str(target or "")

    if "/" not in text:
        return "cluster-scoped", text

    namespace, name = text.split("/", 1)

    return namespace or "cluster-scoped", name


def decision(
    verdict: dict[str, Any],
    action: str,
    target: str,
    outcome: str,
    reason: str,
    mode: str,
    detail: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build one decision, shaped to the columns of the Dead Man's Chest."""

    return {
        "principal": verdict.get("principal") or "unknown",
        "finding_kind": verdict.get("kind") or "unknown",
        "technique_id": verdict.get("technique_id"),
        "assessment": verdict.get("assessment") or "needs_review",
        "confidence": verdict.get("confidence") or "low",
        "action": action,
        "target": target,
        "mode": mode,
        "outcome": outcome,
        "reason": reason,
        "detail": detail or {},
    }


def plan(
    verdicts: list[dict[str, Any]],
    mode: str = "dry_run",
    max_targets: int = MAX_TARGETS,
) -> list[dict[str, Any]]:
    """Return one decision per verdict, or one per named target."""

    if mode not in MODES:
        raise ValueError("unknown mode: {}".format(mode))

    decisions: list[dict[str, Any]] = []
    planned = 0

    for verdict in verdicts:
        assessment = verdict.get("assessment")

        if assessment != ACTIONABLE_ASSESSMENT:
            decisions.append(
                decision(
                    verdict,
                    "none",
                    "none",
                    OUTCOME_REFUSED,
                    "assessment {} is not actionable".format(
                        assessment or "missing"
                    ),
                    mode,
                )
            )
            continue

        resource = verdict.get("resource")
        action = action_for(resource)

        if action is None:
            decisions.append(
                decision(
                    verdict,
                    "none",
                    "none",
                    OUTCOME_REFUSED,
                    "no action is mapped for resource {}".format(
                        resource or "unnamed"
                    ),
                    mode,
                )
            )
            continue

        source = verdict.get("target_source") or "finding"

        targets = [
            item
            for item in (verdict.get("objects") or [])
            if item
        ]

        if not targets:
            decisions.append(
                decision(
                    verdict,
                    action,
                    "unresolved",
                    OUTCOME_REFUSED,
                    "no object name available for {}".format(resource),
                    mode,
                )
            )
            continue

        for target in targets:
            namespace, name = split_target(target)

            if not name:
                decisions.append(
                    decision(
                        verdict,
                        action,
                        str(target),
                        OUTCOME_REFUSED,
                        "target names no object",
                        mode,
                    )
                )
                continue

            if namespace in PROTECTED_NAMESPACES:
                decisions.append(
                    decision(
                        verdict,
                        action,
                        target,
                        OUTCOME_REFUSED,
                        "namespace {} is protected".format(namespace),
                        mode,
                    )
                )
                continue

            if planned >= max_targets:
                decisions.append(
                    decision(
                        verdict,
                        action,
                        target,
                        OUTCOME_REFUSED,
                        "blast radius cap of {} reached".format(
                            max_targets
                        ),
                        mode,
                    )
                )
                continue

            evidence = {
                "namespace": namespace,
                "name": name,
                "resource": resource,
                "target_source": source,
                "rule_override": bool(
                    verdict.get("rule_override")
                ),
                "model_assessment": verdict.get("model_assessment"),
                "second_assessment": verdict.get("second_assessment"),
                "second_state": verdict.get("second_state") or "not_consulted",
                "judges_disagree": bool(verdict.get("judges_disagree")),
            }
            

            decisions.append(
                decision(
                    verdict,
                    action,
                    target,
                    OUTCOME_PLANNED,
                    "planned from {} evidence".format(source),
                    mode,
                    evidence,
                )
            )

            planned += 1

    return decisions