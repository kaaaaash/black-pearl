"""Run the Responder over a set of verdicts.

One invocation is one response, and one response is one run_id. Everything
that happened, in the order it was decided, is readable from the chest with
a single identifier.

The chest is not optional. If the ledger cannot be reached this exits without
planning anything, because the point of the Responder is not that it acts but
that it can be held to account for acting.

Dry run is the default. Execution needs both --mode execute and the kill
switch in the environment.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from chest.ledger import Chest, ChestUnavailable, database_url
from responder.execute import execute
from responder.plan import MAX_TARGETS, plan
from responder.record import record_all


EXIT_CHEST_UNAVAILABLE = 1
EXIT_BAD_VERDICTS = 2
EXIT_CHAIN_BROKEN = 3

OUTCOMES = ("planned", "refused", "succeeded", "failed")
from responder.notify import notify, webhook_url

def load_verdicts(path: str) -> list[dict[str, Any]]:
    """Read a verdicts file. The Analyst writes a list."""
    with open(path, encoding="utf-8") as handle:
        loaded = json.load(handle)

    if isinstance(loaded, dict) and isinstance(
        loaded.get("verdicts"), list
    ):
        return loaded["verdicts"]

    if not isinstance(loaded, list):
        raise ValueError(
            "expected a list of verdicts, found {}".format(
                type(loaded).__name__
            )
        )

    return loaded


def summarise(entries: list[dict[str, Any]]) -> dict[str, int]:
    """Count outcomes, keeping every known outcome visible even at zero."""
    counts = {name: 0 for name in OUTCOMES}

    for entry in entries:
        name = entry.get("outcome") or "unknown"
        counts[name] = counts.get(name, 0) + 1

    return counts


def format_report(
    run_id: str | None,
    mode: str,
    decisions: list[dict[str, Any]],
    results: list[dict[str, Any]],
    chain: dict[str, Any],
) -> str:
    """A report an operator can read at three in the morning."""
    lines = []

    lines.append("run {}".format(run_id or "not recorded"))
    lines.append("mode {}".format(mode))
    lines.append("")
    lines.append("planning: {}".format(summarise(decisions)))

    for item in decisions:
        lines.append(
            "  {:9} {:28} {:34} {}".format(
                item["outcome"],
                item["action"],
                item["target"],
                item["reason"],
            )
        )

    if results:
        lines.append("")
        lines.append("execution: {}".format(summarise(results)))

        for item in results:
            lines.append(
                "  {:9} {:28} {:34} {}".format(
                    item["outcome"],
                    item["action"],
                    item["target"],
                    item["reason"],
                )
            )

    lines.append("")
    lines.append(
        "chest: {} rows checked, {}".format(
            chain["rows_checked"],
            chain["note"],
        )
    )

    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Plan containment for a set of verdicts, record it, "
            "and optionally carry it out."
        )
    )

    parser.add_argument(
        "--verdicts",
        required=True,
        help="verdicts file written by the Analyst",
    )

    parser.add_argument(
        "--mode",
        choices=("dry_run", "execute"),
        default="dry_run",
        help=(
            "dry_run plans only; execute also needs "
            "the kill switch"
        ),
    )

    parser.add_argument(
        "--max-targets",
        type=int,
        default=MAX_TARGETS,
        help="cap on objects one run may act against",
    )

    parser.add_argument(
        "--chest-env",
        default="DATABASE_URL",
        help="which environment variable holds the chest connection string",
    )

    parser.add_argument(
        "--out",
        help="write the decisions to this file as JSON",
    )

    args = parser.parse_args(argv)

    try:
        verdicts = load_verdicts(args.verdicts)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print("cannot read verdicts: {}".format(error))
        return EXIT_BAD_VERDICTS

    try:
        url = database_url(args.chest_env)
    except Exception as error:
        print(
            "cannot resolve the chest connection: {}".format(
                error
            )
        )
        return EXIT_CHEST_UNAVAILABLE

    decisions = plan(
        verdicts,
        mode=args.mode,
        max_targets=args.max_targets,
    )

    results: list[dict[str, Any]] = []
    run_id = None

    try:
        receipts = record_all(
            decisions,
            url=url,
        )

        if receipts:
            run_id = receipts[0]["run_id"]

        if args.mode == "execute":
            results = execute(decisions)

            if results:
                record_all(
                    results,
                    url=url,
                    run_id=run_id,
                )

        with Chest(
            url=url,
            run_id=run_id,
        ) as chest:
            chain = chest.verify()

    except ChestUnavailable as error:
        print(
            "the chest is unavailable, so nothing was carried out: {}".format(
                error
            )
        )
        return EXIT_CHEST_UNAVAILABLE

    print(
        format_report(
            run_id,
            args.mode,
            decisions,
            results,
            chain,
        )
    )

    if args.out:
        payload = {
            "run_id": run_id,
            "mode": args.mode,
            "decisions": decisions,
            "results": results,
            "chain": chain,
        }

        Path(args.out).write_text(
            json.dumps(
                payload,
                indent=2,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )

        print("wrote {}".format(args.out))
    # Announcing the run comes last and cannot change its outcome. A Slack
    # outage is not a failed containment, so nothing here touches the exit code
    # and nothing here raises. Results are appended to decisions so that an
    # execute run announces what happened as well as what was intended.
    announcement = notify({"run_id": run_id, "mode": args.mode, "decisions": list(decisions) + list(results)})

    if announcement["sent"]:
        print("slack: {}".format(announcement["reason"]))
    elif webhook_url():
        print("slack: not announced, {}".format(announcement["reason"]))

    if not chain["intact"]:
        print(
            "the chest chain is broken at row {}".format(
                chain["broken_at"]
            )
        )
        return EXIT_CHAIN_BROKEN

    return 0


if __name__ == "__main__":
    sys.exit(main())