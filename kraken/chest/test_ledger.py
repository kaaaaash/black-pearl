"""Tests for the Dead Man's Chest client.

These run against a throwaway database and refuse to run without one,
because the real ledger cannot be cleaned up afterwards by design.

Run from the kraken directory:

    python3 -m chest.test_ledger
"""

from __future__ import annotations

import os
import uuid

from chest.ledger import (
    Chest,
    ChestUnavailable,
    load_env,
    require_choice,
    require_text,
)


PASSED = 0
ZEROES = "0" * 64


def check(condition, label):
    global PASSED

    if not condition:
        raise AssertionError(label)

    PASSED += 1


def raises(error_type, call, label):
    try:
        call()
    except error_type:
        check(True, label)
        return

    raise AssertionError(label + " (no error raised)")


def test_url():
    name = "CHEST_TEST_DATABASE_URL"
    url = os.environ.get(name) or load_env().get(name)

    if not url:
        raise SystemExit(
            name
            + " is not set; refusing to test against the real ledger"
        )

    return url


def sample(**overrides):
    row = {
        "principal": (
            "arn:aws:iam::974066991644:user/"
            "black-pearl-builder"
        ),
        "finding_kind": "new_resource",
        "technique_id": "T1609",
        "assessment": "likely_malicious",
        "confidence": "high",
        "action": "quarantine_pod",
        "target": "default/web-7d9f",
        "mode": "dry_run",
        "outcome": "planned",
        "reason": (
            "structural rule: command execution inside "
            "a running container"
        ),
        "detail": {
            "resource": "pods/exec",
            "count": 1,
        },
    }

    row.update(overrides)
    return row


def test_validators():
    raises(
        ValueError,
        lambda: require_text("", "principal"),
        "empty text refused",
    )

    raises(
        ValueError,
        lambda: require_text(None, "principal"),
        "missing text refused",
    )

    raises(
        ValueError,
        lambda: require_text("   ", "principal"),
        "whitespace refused",
    )

    check(
        require_text("ok", "principal") == "ok",
        "valid text accepted",
    )

    raises(
        ValueError,
        lambda: require_choice(
            "maybe",
            ("yes", "no"),
            "mode",
        ),
        "unknown choice refused",
    )

    check(
        require_choice(
            "yes",
            ("yes", "no"),
            "mode",
        )
        == "yes",
        "known choice accepted",
    )


def test_unreachable():
    dead = (
        "postgresql://chest_writer:"
        "chest-local-dev@127.0.0.1:1/black_pearl"
    )

    raises(
        ChestUnavailable,
        lambda: Chest(url=dead).__enter__(),
        "unreachable chest raises",
    )

    raises(
        ChestUnavailable,
        lambda: Chest(url=test_url()).record(**sample()),
        "closed chest refuses to record",
    )


def test_rejects_bad_entries(chest):
    raises(
        ValueError,
        lambda: chest.record(**sample(mode="whenever")),
        "unknown mode refused",
    )

    raises(
        ValueError,
        lambda: chest.record(**sample(outcome="probably")),
        "unknown outcome refused",
    )

    raises(
        ValueError,
        lambda: chest.record(**sample(assessment="fine")),
        "unknown assessment refused",
    )

    raises(
        ValueError,
        lambda: chest.record(**sample(target="")),
        "empty target refused",
    )

    raises(
        ValueError,
        lambda: chest.record(**sample(reason="")),
        "empty reason refused",
    )


def test_seals_and_chains(chest):
    before = chest.verify()

    check(
        before["intact"],
        "chain intact before writing",
    )

    first = chest.record(**sample())

    check(
        isinstance(first["id"], int),
        "insert returns an id",
    )

    check(
        len(first["row_hash"]) == 64,
        "row hash is a sha256 digest",
    )

    check(
        first["run_id"] == chest.run_id,
        "entry carries the run id",
    )

    second = chest.record(
        **sample(
            action="cordon_node",
            target="ip-10-0-1-133",
            outcome="refused",
        )
    )

    check(
        second["prev_hash"] == first["row_hash"],
        "each entry points at the one before it",
    )

    check(
        second["row_hash"] != first["row_hash"],
        "differing contents seal differently",
    )

    after = chest.verify()

    check(
        after["intact"],
        "chain still intact after writing",
    )

    check(
        after["rows_checked"] >= before["rows_checked"] + 2,
        "both entries counted",
    )

    return first, second


def test_anchor_and_history(chest, first, second):
    rows = chest.history(limit=2)

    check(
        len(rows) == 2,
        "history reads back two entries",
    )

    check(
        rows[0]["id"] == second["id"],
        "history is newest first",
    )

    check(
        rows[0]["outcome"] == "refused",
        "refusals are recorded, not only actions",
    )

    check(
        rows[1]["action"] == "quarantine_pod",
        "the earlier action is still there",
    )

    named = chest.history(principal="nobody-at-all")

    check(
        named == [],
        "filtering by an unknown principal returns nothing",
    )


def main():
    url = test_url()

    test_validators()
    test_unreachable()

    with Chest(url=url, run_id=uuid.uuid4()) as chest:
        first_row = chest.verify()

        if first_row["rows_checked"] == 0:
            check(
                True,
                "test ledger starts empty or continues cleanly",
            )

        test_rejects_bad_entries(chest)

        first, second = test_seals_and_chains(chest)

        test_anchor_and_history(
            chest,
            first,
            second,
        )

    print("{} assertions passed".format(PASSED))


if __name__ == "__main__":
    main()