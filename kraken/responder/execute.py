"""Carry out planned containment, or refuse and say why.

This is the only module in the project that changes a cluster. Everything
about it is arranged so that doing nothing is the default and acting requires
three separate things to be true: a decision that was planned, a mode of
execute, and a kill switch set in the environment.

It re-checks the guardrails it was handed. plan.py already refused protected
namespaces and unmapped actions, but a module that can delete pods must not
trust its input, including input from us.

kubectl is invoked as a subprocess rather than through a client library. The
Analyst is stdlib-only because a silent pip failure during a wifi outage cost
us an evening, and the component that can delete things is the last place to
start taking on dependencies.
"""

from __future__ import annotations

import os
import subprocess
from typing import Any, Callable

from responder.plan import (
    PROTECTED_NAMESPACES,
    iam_user_name,
    split_target,
    valid_iam_access_key_id,
    valid_iam_user_name,
)


KILL_SWITCH = "RESPONDER_ENABLED"
ENABLED_VALUE = "yes"

COMMAND_TIMEOUT_SECONDS = 20

KUBECTL = "kubectl"

OUTCOME_SUCCEEDED = "succeeded"
OUTCOME_UNCHANGED = "unchanged"
OUTCOME_FAILED = "failed"
OUTCOME_REFUSED = "refused"

# The complete set of things this module may do, stated rather than derived.
# Deriving it from the resource table meant an implemented action could be
# refused at execution time because no resource happened to map to it yet.
ALLOWED_ACTIONS = (
    "label_pod_quarantined",
    "delete_pod",
    "revoke_cluster_role_binding",
    "cordon_node",
    "deactivate_iam_access_key",
)


def enabled() -> bool:
    """The kill switch. Absent means off."""
    return (
        os.environ.get(KILL_SWITCH, "").strip().lower()
        == ENABLED_VALUE
    )


def command_for(
    action: str,
    namespace: str,
    name: str,
    access_key_id: str | None = None,
) -> list[str] | None:
    """Build the command for an action, or None if the action is not allowed.

    Every command is idempotent. Labelling overwrites, deletions ignore a
    missing object, cordoning a cordoned node is a no-op. A response that
    cannot be safely repeated is a response nobody will dare retry.
    """
    if action == "label_pod_quarantined":
        return [
            KUBECTL,
            "label",
            "pod",
            name,
            "-n",
            namespace,
            "quarantine=true",
            "--overwrite",
        ]

    if action == "delete_pod":
        return [
            KUBECTL,
            "delete",
            "pod",
            name,
            "-n",
            namespace,
            "--ignore-not-found",
        ]

    if action == "revoke_cluster_role_binding":
        return [
            KUBECTL,
            "delete",
            "clusterrolebinding",
            name,
            "--ignore-not-found",
        ]

    if action == "cordon_node":
        return [
            KUBECTL,
            "cordon",
            name,
        ]

    if action == "deactivate_iam_access_key":
        if namespace != "iam-user" or not valid_iam_access_key_id(access_key_id):
            return None
        if not valid_iam_user_name(name):
            return None
        return [
            "aws",
            "iam",
            "update-access-key",
            "--user-name",
            name,
            "--access-key-id",
            access_key_id,
            "--status",
            "Inactive",
        ]

    return None


def successful_outcome(
    action: str,
    stdout: str,
    stderr: str = "",
) -> str:
    """Distinguish a confirmed no-op from a successful command.

    Use kubectl's acknowledgement, not a preflight read that could race with
    another responder. Only known, action-specific no-op output counts as
    unchanged; unfamiliar output keeps the existing success semantics.
    """
    output = " ".join(
        part.strip() for part in (stdout, stderr) if part.strip()
    )
    if action in ("delete_pod", "revoke_cluster_role_binding"):
        # --ignore-not-found may be silent or acknowledge the absent object.
        if not output or "not found" in output.lower():
            return OUTCOME_UNCHANGED
    elif action == "label_pod_quarantined":
        if output.startswith("pod/") and output.endswith(" not labeled"):
            return OUTCOME_UNCHANGED
    elif action == "cordon_node":
        if output.startswith("node/") and output.endswith(" already cordoned"):
            return OUTCOME_UNCHANGED
    return OUTCOME_SUCCEEDED


def run_command(
    argv: list[str],
) -> tuple[int, str, str]:
    """Run a command and return code, stdout, stderr. Never raises."""
    try:
        completed = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
            check=False,
        )
    except FileNotFoundError:
        return 127, "", "kubectl is not on PATH"
    except subprocess.TimeoutExpired:
        return (
            124,
            "",
            "timed out after {} seconds".format(
                COMMAND_TIMEOUT_SECONDS
            ),
        )

    return (
        completed.returncode,
        completed.stdout.strip(),
        completed.stderr.strip(),
    )


def result(
    decision: dict[str, Any],
    outcome: str,
    reason: str,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """A decision's outcome, shaped for the chest exactly as the plan was."""
    record = dict(decision)
    record["mode"] = "execute"
    record["outcome"] = outcome
    record["reason"] = reason

    detail = dict(decision.get("detail") or {})
    detail.update(extra or {})
    record["detail"] = detail

    return record


def execute(
    decisions: list[dict[str, Any]],
    runner: Callable[
        [list[str]],
        tuple[int, str, str],
    ] = run_command,
) -> list[dict[str, Any]]:
    """Act on planned decisions only, and report an outcome for each one."""
    results: list[dict[str, Any]] = []
    switch = enabled()

    for decision in decisions:
        if decision.get("outcome") != "planned":
            continue

        action = decision.get("action") or "none"
        detail = decision.get("detail") or {}
        access_key_id = None
        if action == "deactivate_iam_access_key":
            namespace = "iam-user"
            name = iam_user_name(decision.get("principal"))
            if (
                name is None
                or detail.get("iam_user_name") != name
                or not valid_iam_access_key_id(detail.get("access_key_id"))
                or decision.get("target") != decision.get("principal")
            ):
                results.append(
                    result(
                        decision,
                        OUTCOME_REFUSED,
                        "principal action requires a matching IAM user ARN "
                        "and one exact long-term access key ID",
                    )
                )
                continue
            access_key_id = detail["access_key_id"]
        else:
            namespace, name = split_target(decision.get("target"))

        if not switch:
            results.append(
                result(
                    decision,
                    OUTCOME_REFUSED,
                    "responder is disabled: {} is not set to {}".format(
                        KILL_SWITCH,
                        ENABLED_VALUE,
                    ),
                )
            )
            continue

        if action not in ALLOWED_ACTIONS:
            results.append(
                result(
                    decision,
                    OUTCOME_REFUSED,
                    "action {} is not on the allowlist".format(
                        action
                    ),
                )
            )
            continue

        if namespace in PROTECTED_NAMESPACES:
            results.append(
                result(
                    decision,
                    OUTCOME_REFUSED,
                    "namespace {} is protected".format(
                        namespace
                    ),
                )
            )
            continue

        if not name:
            results.append(
                result(
                    decision,
                    OUTCOME_REFUSED,
                    "target names no object",
                )
            )
            continue

        argv = command_for(
            action,
            namespace,
            name,
            access_key_id=access_key_id,
        )

        if argv is None:
            results.append(
                result(
                    decision,
                    OUTCOME_REFUSED,
                    "no command is defined for {}".format(
                        action
                    ),
                )
            )
            continue

        code, out, err = runner(argv)

        if code == 0:
            outcome = successful_outcome(action, out, err)
            results.append(
                result(
                    decision,
                    outcome,
                    out or (
                        "object already absent"
                        if outcome == OUTCOME_UNCHANGED else "completed"
                    ),
                    {
                        "command": " ".join(argv),
                        "exit_code": code,
                        "stdout": out,
                        "stderr": err,
                    },
                )
            )
            continue

        results.append(
            result(
                decision,
                OUTCOME_FAILED,
                err or "exit {}".format(code),
                {
                    "command": " ".join(argv),
                    "exit_code": code,
                },
            )
        )

    return results
