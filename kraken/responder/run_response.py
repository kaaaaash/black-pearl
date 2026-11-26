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
import uuid
from pathlib import Path
from typing import Any

from chest.ledger import Chest, ChestUnavailable, OUTCOMES, database_url
from responder.execute import execute
from responder.notify import notify
from responder.plan import MAX_TARGETS, plan
from responder.record import record_all


EXIT_CHEST_UNAVAILABLE = 1
EXIT_BAD_VERDICTS = 2
EXIT_CHAIN_BROKEN = 3
EXIT_RESOLUTION_FAILED = 4

def load_verdicts(path: str) -> list[dict[str, Any]]:
    """Read a verdicts file. The Analyst writes a list."""
    with open(path, encoding="utf-8") as handle:
        loaded = json.load(handle)

    if isinstance(loaded, dict) and isinstance(
        loaded.get("verdicts"), list
    ):
        loaded = loaded["verdicts"]

    if not isinstance(loaded, list):
        raise ValueError(
            "expected a list of verdicts, found {}".format(
                type(loaded).__name__
            )
        )

    for index, verdict in enumerate(loaded):
        if not isinstance(verdict, dict):
            raise ValueError("verdict {} must be an object".format(index))
        objects = verdict.get("objects")
        if objects is not None and (
            not isinstance(objects, list)
            or any(not isinstance(item, str) for item in objects)
        ):
            raise ValueError(
                "verdict {} objects must be a list of names".format(index)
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
        help="write the complete run report to this file as JSON",
    )
    parser.add_argument(
        "--resolve-targets",
        action="store_true",
        help="look up unnamed targets in the CloudWatch audit log (opt-in)",
    )
    parser.add_argument(
        "--cluster",
        help="EKS cluster whose audit log should be queried",
    )
    parser.add_argument("--region", default="ap-south-1")
    parser.add_argument(
        "--minutes",
        type=int,
        default=20,
        help="audit lookup window in minutes (default: 20)",
    )

    args = parser.parse_args(argv)
    if args.max_targets < 0:
        parser.error("--max-targets must not be negative")
    if args.minutes <= 0:
        parser.error("--minutes must be greater than zero")
    if args.resolve_targets and not (args.cluster or "").strip():
        parser.error("--resolve-targets requires --cluster")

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

    resolution = {
        "enabled": args.resolve_targets,
        "attempted": 0,
        "resolved": 0,
        "credentials_resolved": 0,
        "events_read": 0,
    }
    if args.resolve_targets:
        try:
            # Keep AWS dependencies and network access off the default path.
            from responder.resolve import enrich

            verdicts, stats = enrich(
                verdicts, args.cluster, args.region, args.minutes
            )
        except Exception as error:
            print(
                "target resolution failed ({}); nothing was carried out".format(
                    type(error).__name__
                )
            )
            return EXIT_RESOLUTION_FAILED
        resolution.update(stats)
        resolution.update(
            cluster=args.cluster, region=args.region, minutes=args.minutes
        )

    decisions = plan(
        verdicts,
        mode=args.mode,
        max_targets=args.max_targets,
    )

    results: list[dict[str, Any]] = []
    run_id = str(uuid.uuid4())

    try:
        record_all(
            decisions,
            url=url,
            run_id=run_id,
        )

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
            "the chest is unavailable; stopping the run. "
            "Check cluster state if execution was attempted: {}".format(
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

    # Notification is best effort, but its outcome belongs in the report.
    # Invoke it even without --out so the delivery path does not depend on
    # whether the operator requested a JSON copy.
    announcement = notify({
        "run_id": run_id,
        "mode": args.mode,
        "decisions": list(decisions) + list(results),
    })
    print("slack: {}".format(announcement["reason"]))

    payload = {
        "run_id": run_id,
        "mode": args.mode,
        "decisions": decisions,
        "results": results,
        "chain": chain,
        "resolution": resolution,
        "notification": announcement,
    }
    if args.out:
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
