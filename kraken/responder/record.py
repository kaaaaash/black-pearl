"""Write response decisions into the Dead Man's Chest.

One run, one connection, one run_id. A reviewer can pull a single identifier
and read the whole response in the order it was decided, including what we
declined to do and why.

This module never catches ChestUnavailable. If the ledger cannot be reached,
the caller must stop. An action nobody can audit is worse than an attacker
left in place for another minute.
"""

from __future__ import annotations

from typing import Any

from chest.ledger import Chest


REQUIRED_FIELDS = (
    "principal",
    "finding_kind",
    "assessment",
    "confidence",
    "action",
    "target",
    "mode",
    "outcome",
    "reason",
)


def validate(decisions: list[dict[str, Any]]) -> None:
    """Check every decision before the first one is written.

    The Chest cannot retract a row. Validating as we go would leave a half
    recorded run that looks like a crash mid-response, so everything is
    checked while nothing has been committed.
    """
    for index, item in enumerate(decisions):
        missing = [
            name
            for name in REQUIRED_FIELDS
            if not item.get(name)
        ]

        if missing:
            raise ValueError(
                "decision {} is missing {}".format(
                    index,
                    ", ".join(missing),
                )
            )


def record_all(
    decisions: list[dict[str, Any]],
    url: str | None = None,
    run_id: str | None = None,
) -> list[dict[str, Any]]:
    """Append every decision, in the order it was made, and return the receipts."""
    validate(decisions)

    receipts: list[dict[str, Any]] = []

    with Chest(url=url, run_id=run_id) as chest:
        for item in decisions:
            receipts.append(
                chest.record(
                    principal=item["principal"],
                    finding_kind=item["finding_kind"],
                    assessment=item["assessment"],
                    confidence=item["confidence"],
                    action=item["action"],
                    target=item["target"],
                    mode=item["mode"],
                    outcome=item["outcome"],
                    reason=item["reason"],
                    technique_id=item.get("technique_id"),
                    detail=item.get("detail") or {},
                )
            )

    return receipts