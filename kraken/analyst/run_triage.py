"""Run the Analyst over a findings file and write assessed verdicts.

Usage:
    python3 kraken/analyst/run_triage.py --findings kraken/findings.json

Reads credentials from .env at the repository root. Writes verdicts.json
next to the findings file unless told otherwise.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from client import ChatError, make_caller  # noqa: E402
from smoke_test import load_env  # noqa: E402
from triage import triage_all  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]


def load_findings(path: Path) -> list[dict]:
    """Read a findings file, accepting either a bare list or detect.py's object."""
    document = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(document, list):
        return document
    if isinstance(document, dict):
        findings = document.get("findings")
        if isinstance(findings, list):
            return findings
    raise ValueError(f"{path} does not contain a findings list")


def summarise(verdicts: list[dict]) -> dict[str, int]:
    counts = {
        "total": len(verdicts),
        "triaged": sum(1 for v in verdicts if v.get("triaged")),
        "untriaged": sum(1 for v in verdicts if not v.get("triaged")),
        "likely_malicious": sum(
            1 for v in verdicts if v.get("assessment") == "likely_malicious"
        ),
        "needs_review": sum(1 for v in verdicts if v.get("assessment") == "needs_review"),
        "benign_expected": sum(
            1 for v in verdicts if v.get("assessment") == "benign_expected"
        ),
    }
    return counts


def format_report(verdicts: list[dict]) -> str:
    """Render verdicts as plain text, worst first."""
    if not verdicts:
        return "No findings to assess."

    lines = []
    for index, verdict in enumerate(verdicts, start=1):
        technique = verdict.get("technique_id") or "unmapped"
        name = verdict.get("technique_name") or "not classified"
        tactic = verdict.get("tactic") or "-"
        lines.append(
            "{}. [{}] {} on {}".format(
                index,
                str(verdict.get("severity", "?")).upper(),
                verdict.get("kind", "?"),
                verdict.get("principal", "?"),
            )
        )
        lines.append(f"   technique:  {technique} {name} ({tactic})")
        lines.append(
            "   assessment: {} (confidence {})".format(
                verdict.get("assessment", "?"), verdict.get("confidence", "?")
            )
        )
        lines.append(f"   reasoning:  {verdict.get('rationale', '')}")
        lines.append("")

    counts = summarise(verdicts)
    lines.append(
        "{total} findings assessed, {triaged} mapped, {untriaged} unmapped".format(
            **counts
        )
    )
    lines.append(
        "{likely_malicious} likely malicious, {needs_review} need review, "
        "{benign_expected} expected".format(**counts)
    )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Assess Hunter findings.")
    parser.add_argument("--findings", default=str(REPO_ROOT / "kraken" / "findings.json"))
    parser.add_argument("--out", default=None)
    parser.add_argument(
        "--max-tokens",
        type=int,
        default=256,
        help="Ceiling per verdict. A verdict is a small JSON object.",
    )
    arguments = parser.parse_args()

    findings_path = Path(arguments.findings)
    if not findings_path.exists():
        print(f"no findings file at {findings_path}")
        print("run the Hunter first: python3 kraken/hunter/detect.py --baseline ...")
        return 1

    findings = load_findings(findings_path)
    if not findings:
        print("findings file is empty, nothing to assess")
        return 0

    env = load_env(REPO_ROOT / ".env")
    api_key = env.get("NVIDIA_API_KEY", "").strip()
    model = env.get("NVIDIA_MODEL", "").strip()
    if not api_key or not model:
        print("NVIDIA_API_KEY or NVIDIA_MODEL missing from .env")
        return 1

    print(f"assessing {len(findings)} findings with {model}")
    started = time.monotonic()
    try:
        verdicts = triage_all(
            findings, make_caller(api_key, model, max_tokens=arguments.max_tokens)
        )
    except ChatError as error:
        print(f"the model endpoint is unusable: {error}")
        return 1
    elapsed = time.monotonic() - started

    print()
    print(format_report(verdicts))
    print()
    print(f"completed in {elapsed:.1f}s")

    out_path = Path(arguments.out) if arguments.out else findings_path.with_name(
        "verdicts.json"
    )
    out_path.write_text(json.dumps(verdicts, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
