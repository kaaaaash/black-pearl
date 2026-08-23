"""Tests for writing response decisions into the chest.

These run against black_pearl_test, never the real ledger. The real chest
cannot delete anything by design, so a test suite pointed at it would poison
the evidence it exists to protect.

Rows are read back with str() rather than by column position. This suite is
here to prove that decisions reach the ledger and chain correctly, not to
freeze the shape of a read helper.
"""

from __future__ import annotations

import uuid

from chest.ledger import Chest, ChestUnavailable, database_url
from responder.plan import plan
from responder.record import record_all, validate


passed = 0
failed = 0


def check(condition, label):
    global passed, failed

    if condition:
        passed += 1
    else:
        failed += 1
        print("FAILED: " + label)


def raises(kind, work, label):
    try:
        work()
    except kind:
        check(True, label)
    except Exception as error:
        check(
            False,
            label + " (raised {} instead)".format(
                type(error).__name__
            ),
        )
    else:
        check(False, label + " (raised nothing)")


def test_url():
    try:
        return database_url("CHEST_TEST_DATABASE_URL")
    except Exception:
        raise SystemExit(
            "set CHEST_TEST_DATABASE_URL before running this suite"
        )


URL = test_url()
WHO = "test/record-" + uuid.uuid4().hex[:12]


def verdict(**overrides):
    base = {
        "kind": "new_resource",
        "principal": WHO,
        "severity": "high",
        "technique_id": "T1609",
        "assessment": "likely_malicious",
        "confidence": "high",
        "resource": "pods/exec",
        "objects": ["default/web-1"],
    }

    base.update(overrides)
    return base


# Validation happens before the first write, because a row cannot be retracted.

raises(
    ValueError,
    lambda: validate([{"principal": WHO}]),
    "an incomplete decision is refused",
)

raises(
    ValueError,
    lambda: record_all(
        [{"principal": WHO}],
        url=URL,
    ),
    "and never reaches the chest",
)

with Chest(url=URL) as chest:
    check(
        chest.history(principal=WHO) == [],
        "a failed batch leaves nothing behind",
    )


check(
    validate([]) is None,
    "an empty batch validates",
)


# A real batch: one action planned, one refused for a protected namespace,
# one refused because the Analyst was not confident.

decisions = plan(
    [
        verdict(),
        verdict(objects=["kube-system/etcd-1"]),
        verdict(assessment="needs_review"),
    ]
)

check(
    len(decisions) == 3,
    "three verdicts produce three decisions",
)

receipts = record_all(
    decisions,
    url=URL,
)

check(
    len(receipts) == 3,
    "every decision is recorded, including the refusals",
)

check(
    all(
        set(item)
        == {
            "id",
            "prev_hash",
            "row_hash",
            "recorded_at",
            "run_id",
        }
        for item in receipts
    ),
    "each receipt reports what the database sealed",
)

check(
    len({item["run_id"] for item in receipts}) == 1,
    "one response run carries one run_id",
)

check(
    receipts[1]["prev_hash"] == receipts[0]["row_hash"],
    "consecutive entries are chained",
)

check(
    receipts[2]["prev_hash"] == receipts[1]["row_hash"],
    "and the chain continues through a refusal",
)

check(
    receipts[0]["id"]
    < receipts[1]["id"]
    < receipts[2]["id"],
    "entries are appended in the order they were decided",
)


with Chest(url=URL) as chest:
    state = chest.verify()
    rows = chest.history(
        principal=WHO,
        limit=10,
    )


check(
    state["intact"] is True,
    "the chain is intact after the run",
)

check(
    state["note"] == "chain intact",
    "and the database says so in its own words",
)

check(
    len(rows) == 3,
    "all three entries are readable",
)

text = " ".join(str(row) for row in rows)

check(
    "refused" in text,
    "a refusal is on the record",
)

check(
    "planned" in text,
    "and so is the action",
)

check(
    "namespace kube-system is protected" in text,
    "with the reason it was refused",
)

check(
    "dry_run" in text,
    "and the mode it was decided in",
)


# Fail closed. If the ledger cannot be reached, nothing proceeds.

raises(
    ChestUnavailable,
    lambda: record_all(
        [verdict() and decisions[0]],
        url=(
            "postgresql://nobody:nobody@"
            "127.0.0.1:5432/does_not_exist"
        ),
    ),
    "an unreachable chest stops the run",
)


print("{} assertions passed".format(passed))

if failed:
    print("{} assertions failed".format(failed))
    raise SystemExit(1)