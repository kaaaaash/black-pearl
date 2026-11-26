"""Second head of the Kraken: turn Hunter findings into assessed verdicts.

detect.py answers "what is unusual here". It has no concept of what is
dangerous. A backup job running at an odd hour is unusual and harmless. One
deleted role binding barely moves a rate graph and could be the whole attack.
This module supplies that missing judgement.

Two rules govern the design.

First, the model never invents a MITRE technique. Each finding kind maps to a
short candidate list drawn from TECHNIQUES below, the candidates go into the
prompt, and any identifier that comes back outside that list is rejected. A
plausible looking but fabricated technique number in a security report is
worse than no mapping at all.

Second, the model never sets severity. The deterministic floors in detect.py
own that decision. Handing severity to a non-deterministic component would
reintroduce exactly the false positive problem those floors were written to
fix, and would make the result impossible to reason about after the fact.
"""

from __future__ import annotations

import json
import re
from typing import Callable, Iterable
from policy import ACTIONABLE, authority_note, override_for


# Verified against attack.mitre.org. Keep this table small and curated. A long
# list makes the prompt worse, not better, and every entry here has to be
# defensible when someone asks why a finding was mapped to it.
TECHNIQUES: dict[str, dict[str, str]] = {
    "T1613": {
        "name": "Container and Resource Discovery",
        "tactic": "Discovery",
        "note": "Enumerating pods, nodes, deployments or cluster state.",
    },
    "T1069": {
        "name": "Permission Groups Discovery",
        "tactic": "Discovery",
        "note": "Probing what a credential is allowed to do, often visible as many denials.",
    },
    "T1580": {
        "name": "Cloud Infrastructure Discovery",
        "tactic": "Discovery",
        "note": "Enumerating cloud provider resources behind the cluster.",
    },
    "T1078.004": {
        "name": "Valid Accounts: Cloud Accounts",
        "tactic": "Persistence",
        "note": "Legitimate cloud identity used from an unexpected place or in an unexpected way.",
    },
    "T1098": {
        "name": "Account Manipulation",
        "tactic": "Persistence",
        "note": "Creating or altering accounts, roles or bindings to keep access.",
    },
    "T1610": {
        "name": "Deploy Container",
        "tactic": "Execution",
        "note": "Creating workloads to run code inside the cluster.",
    },
    "T1609": {
        "name": "Container Administration Command",
        "tactic": "Execution",
        "note": "Executing commands in a running container, such as pods/exec.",
    },
    "T1611": {
        "name": "Escape to Host",
        "tactic": "Privilege Escalation",
        "note": "Breaking out of a container onto the node.",
    },
    "T1562.001": {
        "name": "Impair Defenses: Disable or Modify Tools",
        "tactic": "Defense Evasion",
        "note": "Removing or altering security controls, admission policy or audit config.",
    },
    "T1485": {
        "name": "Data Destruction",
        "tactic": "Impact",
        "note": "Destructive deletion of cluster resources.",
    },
}

ASSESSMENTS = ("benign_expected", "needs_review", "likely_malicious")
CONFIDENCES = ("low", "medium", "high")

# How the second judge's opinion relates to the first. "not_consulted" is the
# default, so every verdict written before a second judge existed keeps its
# exact meaning. "unavailable" is deliberately distinct from "agreed": the
# second provider returned 503 under demand and 429 on quota during its first
# hour of use, and a provider outage must never be recorded as consensus.
JUDGE_STATES = ("agreed", "disagreed", "uncompared", "unavailable", "not_consulted")

# Findings that describe the detector's own state rather than cluster activity.
# Sending these to a model would spend a request to be told that a missing
# field is not an intrusion.
SELF_DIAGNOSTIC_KINDS = ("denial_checks_unavailable",)

RATIONALE_LIMIT = 320
CONTROL_PLANE_NAMESPACES = ("kube-system", "kube-node-lease", "kube-public")

# Appended to the prompt when a first reply could not be parsed.
REASK = (
    "\n\nYour previous reply could not be parsed. Reply with the JSON object "
    "only. No prose, no code fence, and no line breaks inside string values."
)
# Activity with no ordinary operational explanation in this cluster. The model
# may add context to these findings but it may not call them benign. Text
# matching is deliberate here: the detector writes detail, so these needles
# must stay aligned with its wording, and the tests assert that they do.
NEVER_BENIGN = (
    ("pods/exec", "command execution inside a running container"),
    ("pods/attach", "attaching to a running container"),
    ("cluster-admin", "grant of cluster admin"),
    ("validatingwebhook", "admission control tampering"),
    ("mutatingwebhook", "admission control tampering"),
    ("falco", "security tooling tampering"),
)

# Activity that may be legitimate but must reach a human either way.
NEEDS_HUMAN = (
    ("clusterrolebinding", "cluster wide permission change"),
    ("rolebinding", "permission change"),
    ("secret", "access to secrets"),
)

DESTRUCTIVE_DELETE_MIN = 10


def clip(text: str) -> str:
    """Shorten a rationale without cutting a word in half."""
    if len(text) <= RATIONALE_LIMIT:
        return text
    clipped = text[: RATIONALE_LIMIT - 3]
    if " " in clipped:
        clipped = clipped[: clipped.rindex(" ")]
    return clipped.rstrip(" ,;:.") + "..."


FENCE = re.compile(r"^\s*```(?:json)?\s*|\s*```\s*$")


def _resource_hints(finding: dict) -> list[str]:
    """Techniques suggested by the resource a finding touches."""
    blob = " ".join(
        str(finding.get(key, "")) for key in ("resource", "detail")
    ).lower()
    hints: list[str] = []
    if "pods/exec" in blob or "pods/attach" in blob:
        hints += ["T1609", "T1611"]
    if "role" in blob or "clusterrole" in blob or "serviceaccount" in blob:
        hints.append("T1098")
    if "secret" in blob:
        hints.append("T1613")
    if "validatingwebhook" in blob or "admission" in blob or "falco" in blob:
        hints.append("T1562.001")
    return hints


def _verbs(finding: dict) -> list[str]:
    """Verbs a finding refers to.

    The detector writes a singular "verb" on verb findings and a plural
    "verbs" list on principal findings, so both spellings are accepted.
    """
    single = str(finding.get("verb", "")).strip().lower()
    if single:
        return [single]
    values = finding.get("verbs")
    if isinstance(values, list):
        return [str(v).strip().lower() for v in values if str(v).strip()]
    return []


def classify_principal(finding: dict) -> str:
    """Describe what kind of identity a finding is about.

    The detector already knows this and the model does not, so stating it
    plainly stops the model inventing provenance it cannot see.
    """
    principal = str(finding.get("principal", ""))
    if not principal:
        return "an identity the finding does not name"
    if principal.startswith("system:serviceaccount:"):
        parts = principal.split(":")
        namespace = parts[2] if len(parts) > 2 else "an unnamed"
        if namespace in CONTROL_PLANE_NAMESPACES:
            return "a service account in the " + namespace + " namespace, which normally means a cluster controller"
        return "a workload service account in the " + namespace + " namespace, an application identity that is not part of the control plane"
    if principal.startswith("system:node:"):
        return "a kubelet identity belonging to one cluster node"
    if principal.startswith("system:") or principal.startswith("eks:"):
        return "an infrastructure identity belonging to the cluster control plane"
    if "AWSServiceRole" in principal:
        return "an AWS service-linked role managed by AWS, not by an operator"
    if ":user/" in principal or ":assumed-role/" in principal:
        return "a human or application credential from outside the cluster"
    return "an identity of unknown provenance"

def candidates_for(finding: dict) -> list[str]:
    """Return the technique identifiers worth offering for one finding.

    Ordering is stable so that prompts are reproducible across runs.
    """
    kind = str(finding.get("kind", ""))
    verbs = _verbs(finding)

    base: list[str] = []
    if kind == "unknown_principal":
        base = ["T1078.004", "T1613", "T1098"]
    elif kind == "new_source_ip":
        base = ["T1078.004", "T1613"]
    elif kind == "denial_burst":
        base = ["T1069", "T1613", "T1078.004"]
    elif kind == "volume_spike":
        base = ["T1613", "T1580"]
    elif kind in ("new_verb", "rare_verb_spike"):
        if any(v.startswith("delete") for v in verbs):
            base = ["T1485", "T1562.001", "T1098"]
        elif any(v in ("create", "patch", "update") for v in verbs):
            base = ["T1610", "T1098", "T1562.001"]
        else:
            base = ["T1613", "T1069"]
    else:
        base = ["T1613"]

    ordered = list(base)
    for hint in _resource_hints(finding):
        if hint not in ordered:
            ordered.append(hint)
    return [t for t in ordered if t in TECHNIQUES]


def build_prompt(finding: dict, candidates: Iterable[str]) -> str:
    """Render the triage prompt for one finding.

    The candidate list is spelled out with tactics and notes so the model is
    choosing between described options rather than recalling a taxonomy.
    """
    lines = [
        "You are a Kubernetes security analyst reviewing one anomaly from an "
        "audit log detector.",
        "",
        "Finding:",
        json.dumps(finding, indent=2, sort_keys=True),
        "",
        "Choose the single best matching technique from this list only:",
    ]
    for identifier in candidates:
        entry = TECHNIQUES[identifier]
        lines.append(
            f"- {identifier} {entry['name']} ({entry['tactic']}): {entry['note']}"
        )
    lines += [
        "",
        f"This principal is {classify_principal(finding)}.",
        "",
        "Judge the activity, not the name. An identity's name is chosen by "
        "whoever created it and proves nothing on its own: a credential "
        "called backup-operator deleting workloads is not thereby a backup. "
        "Only the baseline history and the verbs in the finding are evidence.",
        "",
        "Control plane components and AWS service identities carry out "
        "routine maintenance on their own schedule, so a new verb or a "
        "volume change from one of them is usually expected. That allowance "
        "does not extend to workload service accounts or human credentials.",
        "",
        "Do not default to needs_review. If the activity fits the "
        "principal's ordinary job, answer benign_expected and say why. "
        "Reserve needs_review for activity you cannot account for from the "
        "finding itself, and likely_malicious for activity that only makes "
        "sense as an attack.",
        "",
        "Reply with one JSON object and nothing else. No markdown, no "
        "explanation outside the JSON. Use exactly these keys:",
        '  "technique_id": one identifier from the list above',
        '  "assessment": one of ' + ", ".join(ASSESSMENTS),
        '  "confidence": one of ' + ", ".join(CONFIDENCES),
        '  "rationale": one complete sentence of at most 200 characters, '
        "citing the specific numbers in the finding",
    ]
    return "\n".join(lines)


def strip_fences(text: str) -> str:
    """Remove a markdown code fence if the model wrapped its JSON in one."""
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = FENCE.sub("", cleaned).strip()
    return cleaned


def extract_json_object(text: str) -> dict:
    """Pull the first JSON object out of a model reply.

    Raises ValueError if there is nothing parseable, which the caller turns
    into an unclassified verdict rather than a crash.
    """
    cleaned = strip_fences(text)
    # strict=False tolerates raw newlines and tabs inside string values, which
    # the model emits often enough to matter. A rationale that wraps onto a
    # second line is a formatting quirk, not a reason to lose the verdict.
    try:
        document = json.loads(cleaned, strict=False)
    except json.JSONDecodeError:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start == -1 or end == -1 or end <= start:
            raise ValueError("reply contained no JSON object")
        try:
            document = json.loads(cleaned[start : end + 1], strict=False)
        except json.JSONDecodeError as error:
            raise ValueError(f"reply was not valid JSON: {error}") from error
    if not isinstance(document, dict):
        raise ValueError("reply was JSON but not an object")
    return document


def unclassified(finding: dict, reason: str) -> dict:
    """The verdict used whenever the model cannot be trusted for this finding.

    Severity is carried through untouched, so a failed triage never downgrades
    or hides something the detector considered serious. The structural floors
    still apply, even though there is no model assessment to compare against.
    """
    assessment = "needs_review"
    confidence = "low"
    rule_override = False
    floor, reasons = hard_indicators(finding)

    if floor == "likely_malicious":
        assessment = ACTIONABLE
        confidence = "high"
        rule_override = True
    elif floor == "needs_review":
        confidence = "medium"
        rule_override = True

    rationale = reason
    if reasons:
        rationale = clip(
            "structural rule: " + "; ".join(reasons) + ". " + rationale
        )

    authority = override_for(finding) if assessment != ACTIONABLE else None
    if authority is not None:
        assessment = ACTIONABLE
        confidence = "high"
        rule_override = True
        rationale = clip(
            authority_note(authority, "nothing usable") + " " + rationale
        )

    return {
        "kind": finding.get("kind"),
        "principal": finding.get("principal"),
        "resource": finding.get("resource"),
        "objects": finding.get("objects") or [],
        "granted_roles": finding.get("granted_roles") or [],
        "severity": finding.get("severity"),
        "technique_id": None,
        "technique_name": None,
        "tactic": None,
        "assessment": assessment,
        "confidence": confidence,
        "rule_override": rule_override,
        "model_assessment": None,
        "second_assessment": None,
        "second_state": "not_consulted",
        "judges_disagree": False,
        "rationale": rationale,
        "triaged": False,
    }

def hard_indicators(finding: dict) -> tuple[str, list[str]]:
    """Return the assessment floor this finding cannot fall below, and why."""
    text = (str(finding.get("detail", "")) + " " + str(finding.get("resource", ""))).lower()
    try:
        count = int(finding.get("count") or 0)
    except (TypeError, ValueError):
        count = 0
    severe = [reason for needle, reason in NEVER_BENIGN if needle in text]
    if severe:
        return "likely_malicious", severe
    review = [reason for needle, reason in NEEDS_HUMAN if needle in text]
    if finding.get("public_addresses"):
        review.append("api access from a public address")
    destructive = finding.get("kind") in ("new_verb", "rare_verb_spike")
    if destructive and any(v.startswith("delete") for v in _verbs(finding)) and count >= DESTRUCTIVE_DELETE_MIN:
        review.append("bulk deletion of " + str(count) + " objects")
    if review:
        return "needs_review", review
    return "", []

    
def validate_verdict(finding: dict, document: dict, allowed: Iterable[str]) -> dict:
    """Turn a raw model reply into a verdict, or reject it.

    Every field is checked against a closed set. Anything unexpected produces
    an unclassified verdict, because a wrong mapping stated confidently is
    more damaging than an admitted gap.
    """
    allowed = list(allowed)
    identifier = str(document.get("technique_id", "")).strip()
    if identifier not in allowed:
        return unclassified(
            finding,
            f"model returned technique {identifier or '(none)'}, which was not offered",
        )

    assessment = str(document.get("assessment", "")).strip().lower()
    if assessment not in ASSESSMENTS:
        return unclassified(finding, f"model returned unknown assessment {assessment!r}")

    confidence = str(document.get("confidence", "")).strip().lower()
    if confidence not in CONFIDENCES:
        confidence = "low"

    # An identity absent from the baseline has no history to reason from, so
    # high confidence is not available to the model on those findings. It may
    # still say benign_expected, but it says so as an opinion rather than a
    # settled fact. This is a structural rule, like severity: the detector
    # owns what we know, the model owns only the interpretation.
    if finding.get("kind") == "unknown_principal" and confidence == "high":
        confidence = "medium"
    rationale = clip(" ".join(str(document.get("rationale", "")).split()))
    model_assessment = assessment
    rule_override = False
    floor, reasons = hard_indicators(finding)
    if floor == "likely_malicious" and assessment != "likely_malicious":
        assessment = "likely_malicious"
        confidence = "high"
        rule_override = True
    elif floor == "needs_review" and assessment == "benign_expected":
        assessment = "needs_review"
        confidence = "medium"
        rule_override = True
    if reasons:
        rationale = clip("structural rule: " + "; ".join(reasons) + ". model said: " + rationale)

    # The rules may act without the model's agreement on a small explicit set of
    # structural conditions. See policy.py for the case that produced this: a
    # live grant of cluster admin, assessed as routine administration, capped at
    # needs_review by the weaker of two matching rules, and left in place until
    # the cluster was destroyed. Nothing below can lower an assessment.
    authority = override_for(finding) if assessment != ACTIONABLE else None
    if authority is not None:
        assessment = ACTIONABLE
        confidence = "high"
        rule_override = True
        rationale = clip(authority_note(authority, model_assessment) + " " + rationale)

    entry = TECHNIQUES[identifier]
    return {
        "kind": finding.get("kind"),
        "principal": finding.get("principal"),
        "resource": finding.get("resource"),
        "objects": finding.get("objects") or [],
        "granted_roles": finding.get("granted_roles") or [],
        "severity": finding.get("severity"),
        "technique_id": identifier,
        "technique_name": entry["name"],
        "tactic": entry["tactic"],
        "assessment": assessment,
        "confidence": confidence,
        "rule_override": rule_override,
        "model_assessment": model_assessment,
        "second_assessment": None,
        "second_state": "not_consulted",
        "judges_disagree": False,
        "rationale": rationale,
        "triaged": True,
    }


def triage_finding(
    finding: dict,
    call: Callable[[str], str],
    second_call: Callable[[str], str] | None = None,
) -> dict:
    """Assess one finding.

    `call` takes a prompt and returns the reply text.

    `second_call` is an optional independent judge. The second judge sees the
    same finding and the same candidate list, but never sees the first judge's
    answer.
    """
    if finding.get("kind") in SELF_DIAGNOSTIC_KINDS:
        return unclassified(
            finding,
            "detector self-diagnostic, not cluster activity; no triage attempted",
        )

    candidates = candidates_for(finding)
    if not candidates:
        return unclassified(
            finding,
            "no candidate techniques for this finding kind",
        )

    verdict: dict | None = None

    try:
        reply = call(build_prompt(finding, candidates))
    except Exception as error:  # noqa: BLE001
        verdict = unclassified(
            finding,
            f"triage call failed: {type(error).__name__}",
        )
    else:
        try:
            document = extract_json_object(reply)
        except ValueError:
            # One firm reminder is far cheaper than losing the finding.
            try:
                reply = call(build_prompt(finding, candidates) + REASK)
            except Exception as error:  # noqa: BLE001
                verdict = unclassified(
                    finding,
                    f"retry call failed: {type(error).__name__}",
                )
            else:
                try:
                    document = extract_json_object(reply)
                except ValueError as error:
                    verdict = unclassified(
                        finding,
                        f"after one retry, {error}",
                    )

        if verdict is None:
            verdict = validate_verdict(
                finding,
                document,
                candidates,
            )

    if second_call is None:
        return verdict

    assessment, note = second_opinion(
        finding,
        candidates,
        second_call,
    )

    return apply_second_opinion(
        verdict,
        assessment,
        note,
    )

def second_opinion(
    finding: dict,
    candidates: list[str],
    call: Callable[[str], str],
) -> tuple[str | None, str]:
    """Ask an independent model the same question and return its assessment.

    The second judge sees the same finding and the same prompt, and never sees
    the first judge's answer. An opinion shown the answer is not independent.

    Only the assessment is kept. The technique mapping is discarded on
    purpose. We already derive the mapping reliably. This judge answers one
    question: whether the activity is dangerous.

    There is no re-ask on an unreadable reply. The first judge earns a second
    chance because losing its verdict loses the finding. Here a failure costs
    only the second opinion, and the quota is not free.
    """
    try:
        reply = call(build_prompt(finding, candidates))
    except Exception as error:  # noqa: BLE001 - an absent second judge is not a failed run
        return None, f"second judge unavailable: {type(error).__name__}"

    try:
        document = extract_json_object(reply)
    except ValueError:
        return None, "second judge returned nothing readable"

    assessment = str(
        document.get("assessment", "")
    ).strip().lower()

    if assessment not in ASSESSMENTS:
        return None, (
            f"second judge returned unknown assessment {assessment!r}"
        )

    return assessment, ""


def apply_second_opinion(
    verdict: dict,
    assessment: str | None,
    note: str,
) -> dict:
    """Fold the second judge into a finished verdict.

    Nothing here lowers an assessment. The rules outrank both models, so a
    structural override already at likely_malicious stays exactly where it
    is and simply records that two models were overruled rather than one.

    Escalation runs one way. Either model calling it malicious lifts the
    verdict, and disagreement between independent judges is recorded so a
    human can inspect it.
    """
    if assessment is None:
        verdict["second_state"] = "unavailable"
        # The note goes first. clip trims the tail, and the fact that a judge
        # was never heard from outranks the other judge's prose. Measured: at
        # 315 and 313 characters against a 320 limit, the appended note was
        # cut off the two findings that mattered most.
        verdict["rationale"] = clip(
            note + " " + verdict["rationale"]
        )
        return verdict

    verdict["second_assessment"] = assessment

    first = verdict.get("model_assessment")

    if first is None:
        # The first judge said nothing usable, so there is nothing here to
        # agree or disagree with. Recording this as agreement would put a
        # concurrence in the ledger that never happened. The second opinion is
        # kept and left uncompared, and may still escalate below.
        disagree = False
        verdict["judges_disagree"] = False
        verdict["second_state"] = "uncompared"
    else:
        disagree = assessment != first
        verdict["judges_disagree"] = disagree
        verdict["second_state"] = "disagreed" if disagree else "agreed"

    if assessment == ACTIONABLE and verdict["assessment"] != ACTIONABLE:
        verdict["assessment"] = ACTIONABLE
        verdict["confidence"] = "high"
        verdict["rationale"] = clip(
            "the second judge assessed this as likely_malicious while "
            "the first said "
            + str(first)
            + ". "
            + verdict["rationale"]
        )

    elif disagree and verdict["assessment"] == "benign_expected":
        verdict["assessment"] = "needs_review"
        verdict["confidence"] = "medium"
        verdict["rationale"] = clip(
            "two independent models disagreed, the first said "
            + str(first)
            + ", the second said "
            + assessment
            + ". "
            + verdict["rationale"]
        )

    elif not disagree and assessment == "benign_expected":
        verdict["rationale"] = clip(
            "two independent models both assessed this as benign_expected. "
            + verdict["rationale"]
        )

    return verdict


def triage_all(
    findings: list[dict],
    call: Callable[[str], str],
    second_call: Callable[[str], str] | None = None,
) -> list[dict]:
    """Assess every finding, worst first, so the report reads top down."""
    order = {"high": 0, "medium": 1, "low": 2}
    ranked = sorted(
        findings,
        key=lambda f: order.get(f.get("severity"), 3),
    )
    return [
        triage_finding(
            finding,
            call,
            second_call,
        )
        for finding in ranked
    ]
