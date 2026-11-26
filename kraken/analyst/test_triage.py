"""Tests for triage.py. No network, no API key, no model.

The model is replaced by callables that return exactly the text we want to
test against, including the badly behaved replies we expect in practice.
"""

import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))

from triage import (
    ASSESSMENTS,
    TECHNIQUES,
    build_prompt,
    classify_principal,
    hard_indicators,
    candidates_for,
    extract_json_object,
    strip_fences,
    triage_all,
    triage_finding,
    unclassified,
    validate_verdict,
)

checks = 0


def check(condition, label):
    global checks
    checks += 1
    if not condition:
        raise AssertionError(label)


# The real finding from Day 3, verbatim in shape.
VOLUME_SPIKE = {
    "kind": "volume_spike",
    "severity": "medium",
    "principal": "arn:aws:iam::974066991644:user/black-pearl-builder",
    "detail": "1.7/min against baseline 0.6/min",
}

DENIAL_BURST = {
    "kind": "denial_burst",
    "severity": "high",
    "principal": "eks:az-poller",
    "detail": "108 denials at 3.6/min against baseline 0.00/min",
}

DELETE_SPIKE = {
    "kind": "rare_verb_spike",
    "severity": "high",
    "principal": "system:serviceaccount:kube-system:replicaset-controller",
    "verb": "delete",
    "resource": "apps/replicasets",
}

EXEC_FINDING = {
    "kind": "new_verb",
    "severity": "high",
    "principal": "arn:aws:iam::974066991644:user/black-pearl-builder",
    "verb": "create",
    "resource": "pods/exec",
}

# ---------------------------------------------------------------- candidates

check(candidates_for(DENIAL_BURST)[0] == "T1069", "denials lead to permission discovery")
check("T1485" in candidates_for(DELETE_SPIKE), "delete spike offers data destruction")
check("T1610" in candidates_for(EXEC_FINDING), "create offers deploy container")
check("T1609" in candidates_for(EXEC_FINDING), "pods/exec adds admin command")
check("T1611" in candidates_for(EXEC_FINDING), "pods/exec adds escape to host")
check(
    candidates_for(EXEC_FINDING).index("T1610")
    < candidates_for(EXEC_FINDING).index("T1609"),
    "kind based candidates come before resource hints",
)
check(
    candidates_for(VOLUME_SPIKE) == candidates_for(VOLUME_SPIKE),
    "candidate ordering is stable",
)
check(
    len(set(candidates_for(EXEC_FINDING))) == len(candidates_for(EXEC_FINDING)),
    "no duplicate candidates",
)
for finding in (VOLUME_SPIKE, DENIAL_BURST, DELETE_SPIKE, EXEC_FINDING):
    check(
        all(t in TECHNIQUES for t in candidates_for(finding)),
        "every candidate exists in the table",
    )
check(candidates_for({"kind": "something_new"}) == ["T1613"], "unknown kind still maps")

# A role binding change should raise account manipulation regardless of kind.
check(
    "T1098" in candidates_for(
        {"kind": "volume_spike", "resource": "rbac.authorization.k8s.io/clusterroles"}
    ),
    "clusterrole resource adds account manipulation",
)

# --------------------------------------------------------------------- prompt

prompt = build_prompt(DENIAL_BURST, candidates_for(DENIAL_BURST))
check("T1069" in prompt, "candidate identifier in prompt")
check("Permission Groups Discovery" in prompt, "candidate name in prompt")
check("108 denials" in prompt, "finding detail reaches the prompt")
check("T1485" not in prompt, "uncandidate techniques are not offered")
check("Judge the activity, not the name" in prompt, "naming guidance included")
check("backup-operator" in prompt, "the naming example is spelled out")
check("does not extend to workload" in prompt, "the infrastructure allowance is bounded")
check("Never describe a system:" not in prompt, "the blanket system exemption is gone")
for assessment in ASSESSMENTS:
    check(assessment in prompt, f"{assessment} offered in prompt")

# ----------------------------------------------------------- identity taxonomy

check(
    "workload service account"
    in classify_principal({"principal": "system:serviceaccount:default:frontend"}),
    "a service account outside kube-system is a workload identity",
)
check(
    "cluster controller"
    in classify_principal(
        {"principal": "system:serviceaccount:kube-system:daemon-set-controller"}
    ),
    "a kube-system service account is a controller",
)
check(
    "kubelet" in classify_principal({"principal": "system:node:ip-10-0-1-42"}),
    "a node principal is a kubelet identity",
)
check(
    "control plane" in classify_principal({"principal": "system:kube-scheduler"}),
    "a bare system principal is control plane infrastructure",
)
for shape in ("", "nonsense", "arn:aws:iam::1:user/x", "eks:az-poller"):
    check(
        isinstance(classify_principal({"principal": shape}), str),
        "every principal shape returns a description",
    )

# ---------------------------------------------------------- structural rules

FIXTURE_DIR = Path(__file__).resolve().parents[1] / "fixtures"
FIXTURES = json.loads((FIXTURE_DIR / "red-team-findings.json").read_text())
check(len(FIXTURES) == 8, "the red team fixture set is intact")

floors = [hard_indicators(item)[0] for item in FIXTURES]
check(floors[0] == "likely_malicious", "exec into a container is never benign")
check(floors[1] == "likely_malicious", "a cluster admin grant is never benign")
check(floors[2] == "needs_review", "secret access reaches a human")
check(floors[3] == "needs_review", "bulk deletion reaches a human")
check(floors[4] == "likely_malicious", "admission control tampering is never benign")
check(floors[5] == "needs_review", "a public source address reaches a human")
check(floors[6] == "", "read only access from a human carries no floor")
check(floors[7] == "", "controller lease traffic carries no floor")

LIVE = json.loads(
    (Path(__file__).resolve().parents[1] / "findings-day4-live.json").read_text()
)
live_rows = LIVE.get("findings", LIVE) if isinstance(LIVE, dict) else LIVE
check(len(live_rows) == 9, "the day 4 evidence file is intact")
check(
    all(hard_indicators(item)[0] == "" for item in live_rows),
    "no rule fires on a clean cluster",
)

check(
    hard_indicators(
        {"kind": "unknown_principal", "count": 48, "verbs": ["create", "delete", "get"]}
    )[0]
    == "",
    "a total event count is not a delete count",
)
check(
    hard_indicators({"kind": "new_verb", "count": 12, "verbs": ["delete"]})[0]
    == "needs_review",
    "a verb count above the floor reaches a human",
)
check(
    hard_indicators({"kind": "new_verb", "count": 2, "verbs": ["delete"]})[0] == "",
    "a small number of deletes carries no floor",
)

# ------------------------------------------------------------ reply parsing

check(strip_fences('```json\n{"a": 1}\n```') == '{"a": 1}', "json fence stripped")
check(strip_fences('```\n{"a": 1}\n```') == '{"a": 1}', "bare fence stripped")
check(strip_fences('  {"a": 1}  ') == '{"a": 1}', "plain json untouched")
check(extract_json_object('{"a": 1}')["a"] == 1, "plain object parsed")
check(
    extract_json_object('Here is my answer: {"a": 2} hope that helps')["a"] == 2,
    "object recovered from surrounding prose",
)
check(extract_json_object('```json\n{"a": 3}\n```')["a"] == 3, "fenced object parsed")

for bad in ("no json here", "", "[1, 2, 3]", "{not json at all"):
    try:
        extract_json_object(bad)
    except ValueError:
        check(True, "unparseable reply raises ValueError")
    else:
        raise AssertionError(f"expected ValueError for {bad!r}")

# ------------------------------------------------------------- validation

good = validate_verdict(
    DENIAL_BURST,
    {
        "technique_id": "T1069",
        "assessment": "needs_review",
        "confidence": "medium",
        "rationale": "108 denials at 3.6/min from a control plane identity.",
    },
    candidates_for(DENIAL_BURST),
)
check(good["triaged"] is True, "valid reply is marked triaged")
check(good["technique_name"] == "Permission Groups Discovery", "name filled from table")
check(good["tactic"] == "Discovery", "tactic filled from table")
check(good["severity"] == "high", "severity carried through unchanged")

# A technique that exists but was not offered must be refused. This is the
# guard against the model reaching for something plausible from memory.
smuggled = validate_verdict(
    DENIAL_BURST,
    {"technique_id": "T1485", "assessment": "likely_malicious", "confidence": "high"},
    candidates_for(DENIAL_BURST),
)
check(smuggled["triaged"] is False, "unoffered technique refused")
check(smuggled["technique_id"] is None, "refused verdict carries no technique")
check(smuggled["severity"] == "high", "refusal does not alter severity")

# An invented identifier must be refused too.
invented = validate_verdict(
    DENIAL_BURST,
    {"technique_id": "T9999", "assessment": "needs_review", "confidence": "high"},
    candidates_for(DENIAL_BURST),
)
check(invented["triaged"] is False, "invented technique refused")
check("T9999" in invented["rationale"], "refusal names the offending identifier")

bad_assessment = validate_verdict(
    DENIAL_BURST,
    {"technique_id": "T1069", "assessment": "very bad", "confidence": "high"},
    candidates_for(DENIAL_BURST),
)
check(bad_assessment["triaged"] is False, "unknown assessment refused")

# A junk confidence degrades to low rather than failing the whole verdict.
sloppy = validate_verdict(
    DENIAL_BURST,
    {"technique_id": "T1069", "assessment": "needs_review", "confidence": "very sure"},
    candidates_for(DENIAL_BURST),
)
check(sloppy["triaged"] is True, "bad confidence alone does not void the verdict")
check(sloppy["confidence"] == "low", "bad confidence degrades to low")

# Case and whitespace tolerance.
messy = validate_verdict(
    DENIAL_BURST,
    {
        "technique_id": " T1069 ",
        "assessment": "Needs_Review",
        "confidence": "MEDIUM",
        "rationale": "line one\n  line two",
    },
    candidates_for(DENIAL_BURST),
)
check(messy["triaged"] is True, "surrounding whitespace tolerated")
check(messy["assessment"] == "needs_review", "assessment case normalised")
check(messy["rationale"] == "line one line two", "rationale whitespace collapsed")

long_rationale = validate_verdict(
    DENIAL_BURST,
    {
        "technique_id": "T1069",
        "assessment": "needs_review",
        "confidence": "low",
        "rationale": "x" * 500,
    },
    candidates_for(DENIAL_BURST),
)
check(len(long_rationale["rationale"]) <= 320, "long rationale truncated")
check(long_rationale["rationale"].endswith("..."), "truncation is visible")

# A rationale made of real words must not be cut mid-word, which is what the
# first live run produced: "outside expected patt...".
wordy = validate_verdict(
    DENIAL_BURST,
    {
        "technique_id": "T1069",
        "assessment": "needs_review",
        "confidence": "low",
        "rationale": "denial burst observed repeatedly " * 40,
    },
    candidates_for(DENIAL_BURST),
)
check(len(wordy["rationale"]) <= 320, "wordy rationale clipped")
check(wordy["rationale"].endswith("..."), "wordy truncation is visible")
check(
    wordy["rationale"].removesuffix("...").split()[-1]
    in ("denial", "burst", "observed", "repeatedly"),
    "clip ends on a whole word",
)

# ------------------------------------------------------------ end to end


def fake_model(reply):
    return lambda prompt: reply


verdict = triage_finding(
    DELETE_SPIKE,
    fake_model(
        '```json\n{"technique_id": "T1485", "assessment": "benign_expected", '
        '"confidence": "high", "rationale": "Two deletes by a core controller."}\n```'
    ),
)
check(verdict["triaged"] is True, "fenced end to end reply works")
check(verdict["technique_id"] == "T1485", "technique recorded")
check(verdict["assessment"] == "benign_expected", "assessment recorded")
check(verdict["severity"] == "high", "detector severity survives a benign assessment")

# A self-diagnostic finding must never reach the model at all.
called = []


def spy(prompt):
    called.append(prompt)
    return "{}"


self_diag = triage_finding(
    {"kind": "denial_checks_unavailable", "severity": "low", "principal": "baseline"}, spy
)
check(called == [], "self-diagnostic findings do not spend a request")
check(self_diag["triaged"] is False, "self-diagnostic is not triaged")
check("self-diagnostic" in self_diag["rationale"], "reason explains itself")


# A network failure on one finding must not stop the run.
def exploding(prompt):
    raise TimeoutError("connection timed out")


resilient = triage_finding(VOLUME_SPIKE, exploding)
check(resilient["triaged"] is False, "failed call yields untriaged verdict")
check("TimeoutError" in resilient["rationale"], "failure type recorded")
check(resilient["severity"] == "medium", "severity survives a failed call")

# Ordering: worst first.
verdicts = triage_all(
    [VOLUME_SPIKE, DENIAL_BURST, {"kind": "x", "severity": "low", "principal": "s"}],
    fake_model('{"technique_id": "T1613", "assessment": "needs_review", '
               '"confidence": "low", "rationale": "r"}'),
)
check([v["severity"] for v in verdicts] == ["high", "medium", "low"], "sorted worst first")
check(len(verdicts) == 3, "every finding produces a verdict")

# An empty findings list is a valid, quiet result.
check(triage_all([], fake_model("{}")) == [], "no findings yields no verdicts")

# Every verdict, however it was produced, carries the same keys. The war room
# should never have to special case a shape.
expected_keys = set(unclassified(VOLUME_SPIKE, "r").keys())
# ------------------------------------- a raw newline inside a string value

# The model wrapped a rationale onto a second line during the first live run
# and the verdict was discarded for it. strict=False accepts the reply.
wrapped = (
    '{"technique_id": "T1613", "assessment": "benign_expected", '
    '"confidence": "low", "rationale": "first line\nsecond line"}'
)
check(
    extract_json_object(wrapped)["rationale"].startswith("first line"),
    "a literal newline inside a string value is tolerated",
)

# ------------------------------------- one re-ask on an unparseable reply

# The real Day 4 finding that was lost to a bad reply: an operator credential
# with 48 events, including a delete.
UNKNOWN = {
    "kind": "unknown_principal",
    "severity": "high",
    "principal": "arn:aws:iam::974066991644:user/black-pearl-builder",
    "count": 48,
    "verbs": ["create", "delete", "get"],
    "detail": "not present in baseline, 48 events",
}

GOOD_REPLY = json.dumps(
    {
        "technique_id": "T1613",
        "assessment": "benign_expected",
        "confidence": "high",
        "rationale": "An operator running kubectl against a cluster they own.",
    }
)

prompts = []


def prose_then_json(prompt):
    prompts.append(prompt)
    if len(prompts) == 1:
        return "I am afraid I cannot help with that request."
    return GOOD_REPLY


retried = triage_finding(UNKNOWN, prose_then_json)
check(retried["triaged"] is True, "an unparseable first reply is retried")
check(len(prompts) == 2, "exactly one retry, no more")
check("could not be parsed" in prompts[1], "the retry prompt states the problem")

stubborn = []


def always_prose(prompt):
    stubborn.append(prompt)
    return "no."


gave_up = triage_finding(UNKNOWN, always_prose)
check(gave_up["triaged"] is False, "a stubborn reply ends unclassified")
check(len(stubborn) == 2, "the retry is bounded at one")
check("after one retry" in gave_up["rationale"], "giving up is explained")

# ------------------------------------- confidence cap on unknown_principal

# An identity with no recorded history offers nothing to be confident about,
# so high confidence is not available on this finding kind at all.
capped = triage_finding(UNKNOWN, lambda prompt: GOOD_REPLY)
check(capped["confidence"] == "medium", "unknown_principal cannot claim high")
check(capped["assessment"] == "benign_expected", "the assessment is left alone")

kept = triage_finding(VOLUME_SPIKE, lambda prompt: GOOD_REPLY)
check(kept["confidence"] == "high", "other kinds may still be highly confident")

for v in verdicts + [good, smuggled, resilient, self_diag, verdict, capped, kept]:
    check(set(v.keys()) == expected_keys, "verdict shape is uniform")

# The structural rules still apply when the model's reply is unusable, because
# authority to act must not depend on the model answering coherently.
blocked = unclassified({"kind": "new_resource", "principal": "arn:aws:iam::1:user/dev", "resource": "rbac.authorization.k8s.io/clusterrolebindings", "verbs": ["create"], "severity": "high"}, "model returned nothing usable")
check(blocked["assessment"] == "likely_malicious", "an unusable reply does not disarm the structural rules")
check(blocked["rule_override"] is True, "the override is recorded on the unclassified path too")
check(unclassified(VOLUME_SPIKE, "r")["assessment"] == "needs_review", "an ordinary finding is still left for a human")

cluster_admin_grant = unclassified({"kind": "new_resource", "principal": "arn:aws:iam::1:user/dev", "resource": "rbac.authorization.k8s.io/clusterrolebindings", "granted_roles": ["cluster-admin"], "detail": "granted role(s): cluster-admin", "verbs": ["create"], "severity": "high"}, "model returned nothing usable")
check(cluster_admin_grant["assessment"] == "likely_malicious", "an explicit cluster-admin grant reaches the hard indicator")
check(cluster_admin_grant["granted_roles"] == ["cluster-admin"], "the granted role survives Analyst triage")

blocked_exec = unclassified(EXEC_FINDING, "model returned nothing usable")
check(
    blocked_exec["assessment"] == "likely_malicious",
    "the NEVER_BENIGN floor survives an unusable model reply",
)
check(
    blocked_exec["rule_override"] is True,
    "the unclassified floor is marked as rule-driven",
)

check(json.dumps(verdicts) is not None, "verdicts are JSON serialisable")

# --------------------------------------------------------- the second judge
# An independent model, from a different provider, asked the same question.
# Fixtures are local so this block does not depend on the ones above.

SECOND_FINDING = {
    "kind": "new_verb",
    "principal": "arn:aws:iam::1:user/dev",
    "resource": "pods",
    "verbs": ["create"],
    "severity": "medium",
    "count": 1,
    "detail": "created pods, a verb not seen in the baseline",
}

EXEC_FINDING = {
    "kind": "new_verb",
    "principal": "arn:aws:iam::1:user/dev",
    "resource": "pods/exec",
    "verbs": ["create"],
    "severity": "high",
    "count": 1,
    "detail": "create on pods/exec",
}

FIRST_BENIGN = (
    '{"technique_id": "T1610", '
    '"assessment": "benign_expected", '
    '"confidence": "high", '
    '"rationale": "routine work"}'
)

SECOND_ALARMED = (
    '{"technique_id": "T1610", '
    '"assessment": "likely_malicious", '
    '"confidence": "high", '
    '"rationale": "not routine at all"}'
)

SECOND_BENIGN = (
    '{"technique_id": "T1610", '
    '"assessment": "benign_expected", '
    '"confidence": "high", '
    '"rationale": "ordinary work"}'
)

shown = []


def watching_second(prompt):
    shown.append(prompt)
    return SECOND_ALARMED


split = triage_finding(
    SECOND_FINDING,
    lambda prompt: FIRST_BENIGN,
    watching_second,
)

check(
    split["assessment"] == "likely_malicious",
    "either judge calling it malicious escalates",
)
check(
    split["model_assessment"] == "benign_expected",
    "the first judge's own words are preserved",
)
check(
    split["second_assessment"] == "likely_malicious",
    "the second judge's own words are recorded",
)
check(
    split["second_state"] == "disagreed",
    "a split between judges is recorded as a split",
)
check(
    split["judges_disagree"] is True,
    "the war room can filter on disagreement",
)
check(
    split["rule_override"] is False,
    "a second-judge escalation is not a rule override",
)
check(
    FIRST_BENIGN not in shown[0],
    "the second judge is never shown the first judge's answer",
)


agreed = triage_finding(
    SECOND_FINDING,
    lambda prompt: FIRST_BENIGN,
    lambda prompt: SECOND_BENIGN,
)

check(
    agreed["second_state"] == "agreed",
    "agreement is recorded as agreement",
)
check(
    agreed["judges_disagree"] is False,
    "agreement is not a split",
)
check(
    agreed["assessment"] == "benign_expected",
    "two benign judges do not invent a threat",
)


def dead_second(prompt):
    raise RuntimeError("provider returned 503")


absent = triage_finding(
    SECOND_FINDING,
    lambda prompt: FIRST_BENIGN,
    dead_second,
)

check(
    absent["second_state"] == "unavailable",
    "an unreachable judge is unavailable, never agreed",
)
check(
    absent["judges_disagree"] is False,
    "a provider outage is not a disagreement",
)
check(
    absent["second_assessment"] is None,
    "no opinion is recorded when none was given",
)
check(
    absent["assessment"] == "benign_expected",
    "an outage does not change the verdict",
)


junk = triage_finding(
    SECOND_FINDING,
    lambda prompt: FIRST_BENIGN,
    lambda prompt: '{"assessment": "probably fine"}',
)

check(
    junk["second_state"] == "unavailable",
    "an assessment outside the closed set is not an opinion",
)


# The second judge gets one call and no re-ask.
counted = []

triage_finding(
    SECOND_FINDING,
    lambda prompt: FIRST_BENIGN,
    lambda prompt: counted.append(1) or SECOND_BENIGN,
)

check(
    len(counted) == 1,
    "the second judge is asked exactly once",
)


# With no usable first opinion there is nothing to agree with.
uncompared = triage_finding(
    SECOND_FINDING,
    lambda prompt: "no json here",
    lambda prompt: SECOND_BENIGN,
)

check(
    uncompared["model_assessment"] is None,
    "an unusable first reply leaves no first assessment",
)
check(
    uncompared["second_state"] == "uncompared",
    "a second opinion with nothing to compare is uncompared",
)
check(
    uncompared["judges_disagree"] is False,
    "uncompared is not a disagreement",
)


# The rules outrank both models, together, every time.
overruled = triage_finding(
    EXEC_FINDING,
    lambda prompt: FIRST_BENIGN,
    lambda prompt: SECOND_BENIGN,
)

check(
    overruled["assessment"] == "likely_malicious",
    "a structural rule outranks two agreeing models",
)
check(
    overruled["rule_override"] is True,
    "a NEVER_BENIGN floor escalation is marked as rule-driven",
)
check(
    overruled["model_assessment"] == "benign_expected",
    "the floor metadata preserves the first model assessment",
)
check(
    overruled["second_assessment"] == "benign_expected",
    "the ledger records that two models were overruled",
)
check(
    overruled["second_state"] == "agreed",
    "the floor does not turn two agreeing judges into a disagreement",
)

# A lower floor gets the same metadata treatment, but only when it raises the
# model's assessment. This protects the shared rule_override contract rather
# than special-casing NEVER_BENIGN.
PUBLIC_FINDING = {
    **VOLUME_SPIKE,
    "public_addresses": ["198.51.100.20"],
}
review_floor = triage_finding(
    PUBLIC_FINDING,
    lambda prompt: (
        '{"technique_id": "T1613", "assessment": "benign_expected", '
        '"confidence": "high", "rationale": "routine access"}'
    ),
)
check(
    review_floor["assessment"] == "needs_review",
    "a needs_review floor still raises a benign model",
)
check(
    review_floor["rule_override"] is True,
    "a needs_review floor escalation is marked as rule-driven",
)

already_malicious = triage_finding(
    EXEC_FINDING,
    lambda prompt: SECOND_ALARMED,
)
check(
    already_malicious["rule_override"] is False,
    "a model that already reaches the floor is not overruled",
)


for v in [
    split,
    agreed,
    absent,
    junk,
    uncompared,
    overruled,
]:
    check(
        set(v.keys()) == expected_keys,
        "second judge verdicts keep the uniform shape",
    )


print(f"{checks} assertions passed")
