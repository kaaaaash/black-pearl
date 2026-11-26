"""Offline checks for the response CLI's report and validation seams."""

from __future__ import annotations

import json
import sys
import tempfile
from types import ModuleType
from pathlib import Path

import responder.run_response as cli


passed = 0


def check(condition, label):
    global passed
    if not condition:
        raise AssertionError(label)
    passed += 1


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    verdicts_path = root / "verdicts.json"
    report_path = root / "response.json"
    verdicts_path.write_text(
        json.dumps([
            {
                "kind": "new_resource",
                "principal": "dev",
                "resource": "pods/exec",
                "objects": ["default/web-1"],
                "assessment": "likely_malicious",
                "confidence": "high",
            }
        ]),
        encoding="utf-8",
    )

    loaded = cli.load_verdicts(str(verdicts_path))
    check(len(loaded) == 1, "the CLI loads a verdict list")

    report = {
        "run_id": "run-1",
        "mode": "dry_run",
        "decisions": [
            {"outcome": "unchanged"},
            {"outcome": "refused"},
        ],
        "results": [],
        "chain": {"rows_checked": 2, "note": "chain intact"},
    }
    check(
        cli.summarise(report["decisions"])["unchanged"] == 1,
        "the CLI summary includes unchanged outcomes",
    )

    calls = []

    class FakeChest:
        def __init__(self, url=None, run_id=None):
            self.run_id = run_id

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def verify(self):
            return {
                "rows_checked": 1,
                "broken_at": None,
                "note": "chain intact",
                "intact": True,
            }

    def fake_record(decisions, url=None, run_id=None):
        calls.append((decisions, url, run_id))
        return []

    original = (
        cli.Chest,
        cli.database_url,
        cli.record_all,
        cli.notify,
    )
    cli.Chest = FakeChest
    cli.database_url = lambda name: "postgresql://test"
    cli.record_all = fake_record
    cli.notify = lambda report: {
        "sent": False,
        "reason": "no webhook configured, nothing was announced",
        "message": "safe test message",
    }
    try:
        code = cli.main([
            "--verdicts",
            str(verdicts_path),
            "--out",
            str(report_path),
        ])
    finally:
        (
            cli.Chest,
            cli.database_url,
            cli.record_all,
            cli.notify,
        ) = original

    check(code == 0, "the offline response CLI completes")
    saved = json.loads(report_path.read_text(encoding="utf-8"))
    check("notification" in saved, "the report records notification outcome")
    check(saved["notification"]["sent"] is False, "notification status is preserved")
    check("resolution" in saved, "the report records target-resolution stats")
    check(len(calls) == 1, "the dry run records its decisions once")
    check(calls[0][2] == saved["run_id"], "the report and chest share a run id")

    # Resolution is explicitly opt-in and must finish before planning, so a
    # target obtained from the audit log is the one recorded in the chest.
    resolution_calls = []

    def fake_enrich(verdicts, cluster, region, minutes):
        resolution_calls.append((cluster, region, minutes))
        enriched = [dict(verdict) for verdict in verdicts]
        enriched[0]["objects"] = ["default/resolved-web"]
        enriched[0]["target_source"] = "audit_log"
        return enriched, {"attempted": 1, "resolved": 1, "events_read": 3}

    resolver = ModuleType("responder.resolve")
    resolver.enrich = fake_enrich
    original_resolver = sys.modules.get("responder.resolve")
    original_cli_dependencies = (
        cli.Chest,
        cli.database_url,
        cli.record_all,
        cli.notify,
    )
    cli.Chest = FakeChest
    cli.database_url = lambda name: "postgresql://test"
    cli.record_all = fake_record
    cli.notify = lambda report: {
        "sent": False,
        "reason": "no webhook configured, nothing was announced",
        "message": "safe test message",
    }
    original_execute = cli.execute
    sys.modules["responder.resolve"] = resolver
    cli.execute = lambda decisions: (_ for _ in ()).throw(
        AssertionError("dry-run resolution must never execute actions")
    )
    try:
        resolved_code = cli.main([
            "--verdicts",
            str(verdicts_path),
            "--resolve-targets",
            "--cluster",
            "black-pearl",
            "--region",
            "ap-south-1",
            "--minutes",
            "12",
        ])
    finally:
        if original_resolver is None:
            sys.modules.pop("responder.resolve", None)
        else:
            sys.modules["responder.resolve"] = original_resolver
        cli.execute = original_execute
        (
            cli.Chest,
            cli.database_url,
            cli.record_all,
            cli.notify,
        ) = original_cli_dependencies

    check(resolved_code == 0, "the opt-in resolver path completes")
    check(
        resolution_calls == [("black-pearl", "ap-south-1", 12)],
        "the CLI passes the requested audit lookup scope",
    )
    resolved_decisions = calls[-1][0]
    check(
        resolved_decisions[0]["target"] == "default/resolved-web",
        "the resolved target reaches the plan and ledger",
    )
    check(
        resolved_decisions[0]["detail"]["target_source"] == "audit_log",
        "the source of the resolved target is preserved",
    )

    # If CloudWatch lookup fails, fail closed before the chest or executor is
    # touched. A partial report must not imply that response was carried out.
    def failed_enrich(*args, **kwargs):
        raise RuntimeError("simulated audit lookup failure")

    original_cli_dependencies = (
        cli.Chest,
        cli.database_url,
        cli.record_all,
        cli.notify,
    )
    cli.Chest = FakeChest
    cli.database_url = lambda name: "postgresql://test"
    cli.record_all = fake_record
    cli.notify = lambda report: {
        "sent": False,
        "reason": "no webhook configured, nothing was announced",
        "message": "safe test message",
    }
    resolver.enrich = failed_enrich
    sys.modules["responder.resolve"] = resolver
    cli.execute = lambda decisions: (_ for _ in ()).throw(
        AssertionError("execution must not follow a failed lookup")
    )
    records_before_failure = len(calls)
    try:
        failed_code = cli.main([
            "--verdicts",
            str(verdicts_path),
            "--resolve-targets",
            "--cluster",
            "black-pearl",
        ])
    finally:
        if original_resolver is None:
            sys.modules.pop("responder.resolve", None)
        else:
            sys.modules["responder.resolve"] = original_resolver
        cli.execute = original_execute
        (
            cli.Chest,
            cli.database_url,
            cli.record_all,
            cli.notify,
        ) = original_cli_dependencies

    check(failed_code == cli.EXIT_RESOLUTION_FAILED, "lookup failure has a clear exit code")
    check(
        len(calls) == records_before_failure,
        "lookup failure stops before recording or execution",
    )


print(f"{passed} assertions passed")
