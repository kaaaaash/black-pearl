# Day 7 handover

Date: 29 August 2026. Session ran from roughly 4:20 PM to 6:30 PM IST, deliberately short.

No cluster was created today. Nothing was applied, nothing was destroyed, and the AWS bill for the session is zero. Everything below was proven against evidence committed to the repository on Day 6, replayed offline as many times as it took.

## What Day 7 was for

Day 6 ended with the whole chain working and one thing badly wrong. A live grant of cluster-admin was detected, assessed, and then left alone. The pod that had been exec'd into was quarantined automatically. The privilege escalation, which was the half that actually mattered, was still in place when the cluster was destroyed forty minutes later.

That was written down as the first job for Day 7, and it is now closed. The second job was notifications, because a containment nobody hears about is only half a response.

## The diagnosis I got wrong, and the one that was right

At the end of Day 6 I recorded the cause as the model outvoting the rules. That was wrong, and it took ten minutes of reading the actual committed finding to see why.

Here is the record the rule layer was given, printed from `kraken/findings-day6-attack.json`:

    {
      "count": 2,
      "detail": "touched 'rbac.authorization.k8s.io/clusterrolebindings' 2 times, never seen in baseline",
      "kind": "new_resource",
      "objects": ["cluster-scoped/demo-escalate"],
      "principal": "arn:aws:iam::974066991644:user/black-pearl-builder",
      "resource": "rbac.authorization.k8s.io/clusterrolebindings",
      "severity": "high",
      "verbs": ["create", "get", "list"]
    }

The string `cluster-admin` does not appear anywhere in it.

The rule layer has an entry in `NEVER_BENIGN` for grants of cluster admin, and it matches by looking for the needle `cluster-admin` inside the finding's detail sentence and resource name. Since the detector records object identity and not request bodies, the name of the role that was granted is simply not in the data. That rule has never fired in the life of this project. It could not have. The weaker rule for role bindings matched instead, that one maps to `NEEDS_HUMAN`, and `NEEDS_HUMAN` caps out at `needs_review`, and `plan.py` only acts on `likely_malicious`.

So the platform did not overrule itself. It never knew what had been granted.

This is the second dead rule of the project with exactly the same cause. Day 3 shipped a `"public address"` needle that matched nothing the detector ever emitted. Both were rules written to match English prose rather than structured fields. That pattern is now on the list as something to sweep for properly.

## The fix, and why it is shaped this way

If you cannot tell which permission was handed out, the safe reading is that handing one out is enough. A credential that is not part of the cluster's own machinery, rewriting cluster-wide permissions for the first time in its recorded history, is worth acting on whether the role was cluster-admin or something harmless. The cost of being wrong is asymmetric: a revoked role binding is an inconvenience, an unnoticed cluster-admin grant is the whole incident.

That lives in a new module, `kraken/analyst/policy.py`, and it has a deliberately small surface:

- `AUTHORITY_RESOURCES`, four entries written out by hand: cluster role bindings, cluster roles, and the two admission webhook configurations.
- `MUTATING_VERBS`, so that reading a role binding is not mistaken for granting one.
- `principal_is_infrastructure`, prefixes only.
- `override_for(finding)`, which returns the grounds for acting or `None`.
- `authority_note(...)`, which produces the sentence that goes into the record.

Three things it does not do, each for a reason this project paid for.

It never lowers an assessment. Every path either returns the verdict untouched or raises it. The model may raise alarm and never soften it, and these rules work the same way.

It does not derive its lists from anything. Day 6 produced an allowlist computed from another mapping which silently dropped `delete_pod`, and nothing failed until the constant itself was printed and read.

It does not compute its own idea of what an infrastructure identity is, in the sense of inventing one. More on that below, because that is where I was caught.

## Where the cross-check caught me

The Analyst cannot import from `hunter/`. It runs with only its own directory on the import path, and reaching across that boundary is the `ModuleNotFoundError: No module named 'kraken'` that has cost three separate debugging sessions. So a second definition of "is this an infrastructure identity" was unavoidable.

What is avoidable is a second definition that quietly disagrees with the first. The Day 6 baseline records an `infra` flag for all 33 identities it saw, produced by the other module. So `test_policy.py` loads that committed baseline and asserts my predicate agrees with the detector's own flags on every one of them.

It failed on the first run, on this identity:

    arn:aws:sts::974066991644:assumed-role/AWSServiceRoleForAmazonEKS/eks-event-service-a832174081fb613522bb

The detector says that is not infrastructure. My predicate said it was, purely because the substring `AWSServiceRole` appears in its name.

I had written name-based trust into the security layer. This project has a paragraph in `build_prompt` warning the model not to do exactly that, in those words, because we caught it doing so on Day 4. And it fails in the dangerous direction: being classified as infrastructure means being exempt from automatic containment, so anyone able to choose a role's name could opt out of the Responder.

The detector was right. The name matching is gone. Prefixes only.

That cross-check is the single most valuable thing written today. It is worth more than an import would have been, because it compares behaviour on real recorded identities instead of assuming that shared code means shared judgement.

## The hole underneath the hole

The first version of the wiring put the override in `validate_verdict`, which is the path taken when the model's reply parses. `test_triage.py` then failed on its verdict-shape assertion, which is how I ended up reading `unclassified()` and noticing that it hard-codes `needs_review`.

So with the override only in the parsing path, an unparseable model reply would have put the cluster-admin grant straight back into the state Day 6 ended in. An attacker would not have needed to fool the model. One malformed reply would have done it.

Authority to act cannot depend on the model answering coherently. The override now applies on both paths, and the proof is a run with the model taken out entirely:

    needs_review     | False | pods/exec
    likely_malicious | True  | rbac.authorization.k8s.io/clusterrolebindings
    needs_review     | False | None
    needs_review     | False | None

No prompt, no API key, no network, and the Day 6 escalation is actionable.

## What the live model did this time

The four Day 6 findings were replayed through the real model with the new rule in place. Two results are worth keeping.

The model called all four findings benign. Every one. Including the pod exec and including the cluster-admin grant. Both `likely_malicious` labels in the resulting file came from hand-written rules: one from the older `NEVER_BENIGN` floor, one from the new authority. Remove the rule layer and this replay reports a clean cluster during an active privilege escalation.

And its answer moved. On Day 6 it assessed the grant as `needs_review`. Today, same finding, same temperature zero, it assessed the same grant as `benign_expected`. That is the non-reproducibility measured on Day 4 showing up on live intrusion evidence, and it is the fifth recorded occurrence of the model's prose contradicting its own label: verdict two reads "2 creates on clusterrolebindings from a human IAM user with no prior baseline, but the..." and then files it as expected.

The architectural conclusion from Day 6 stands and is now firmer. The rule layer is the detector. The model supplies narrative and technique mapping, and must not be trusted with the verdict.

## The disagreement is now part of the record

A decision written to the chest carries eleven fixed columns plus a free-form `detail`. Two keys were added to `detail`: `rule_override` and `model_assessment`. So the ledger no longer records only that we acted, it records that we acted while the model objected, and what the objection was.

    planned | revoke_cluster_role_binding |
      {"model_assessment": "benign_expected",
       "name": "demo-escalate",
       "namespace": "cluster-scoped",
       "resource": "rbac.authorization.k8s.io/clusterrolebindings",
       "rule_override": true,
       "target_source": "finding"}

That is append-only, hash-chained history. Six months from now the question "was the automation trigger-happy, or was the model asleep" is answerable from the database rather than from a JSON file in a temp directory.

One honest limitation. The `rule_override` flag only marks the new authority, not the older `NEVER_BENIGN` floor escalations. The pod exec decision shows `rule_override: false` alongside `model_assessment: benign_expected`, so the model disagreed there too and the ledger does not flag it. The field under-reports disagreement. It is not wrong, it is narrower than it looks, and widening it is on the list.

## Notifications

`kraken/responder/notify.py` posts a summary of a run to a Slack webhook. It is built around the position that notification is the least important step in the chain and must behave accordingly.

No path raises. If the webhook is unset, if Slack is unreachable, if Slack returns a 500, the containment has already happened and been sealed, and a failure to announce it must never resemble a failure to act. Nothing in the module writes to the chest either: the ledger records what was done to the cluster, not what we managed to say about it afterwards.

Refusals are counted in the tally but not listed line by line, because a decision not to touch the cluster belongs in the ledger rather than in someone's phone. Messages are capped at twelve lines with a pointer to the ledger. When the rules acted over the model, the message says so and says what the model thought, because that is the sentence a human most needs to read at eleven at night.

The webhook is treated as a credential. It is never returned, never logged, never included in a message, and four assertions exist purely to prove it cannot leak into a result dictionary, which is the sort of thing that ends up in a log file and then in a screenshot.

It is wired into `run_response.py` and needs no flag. With no webhook configured it prints nothing at all. Proven with a deliberately fake webhook:

    chest: 26 rows checked, chain intact
    slack: not announced, slack returned status 404
    exit 0

The run planned its actions, sealed the ledger, reported the Slack failure, and exited zero. That last line is the whole design.

This was wired on the same day it was written, on purpose. Day 6 shipped `resolve.py` fully tested and unreachable from the command line, and it is still unreachable. One of those in the codebase is enough.

## State at the end of Day 7

Commits pushed today, in order:

- `fb55ad6` docs, the Day 6 handover and the quiet window that produced no findings
- `d891f28` the rule layer may act on cluster-wide permission changes without the model
- `5ea7db9` the Day 6 findings replayed, the escalation is now actionable
- `6cef2db` announce a run to Slack, and record when the rules acted over the model

Eleven test suites, all green:

    analyst   test_policy      43
    analyst   test_triage     114
    analyst   test_client      43
    analyst   test_smoke       38
    hunter    test_detect      47
    chest     test_ledger      28
    responder test_plan        34
    responder test_record      19
    responder test_execute     33
    responder test_resolve     26
    responder test_notify      31

456 assertions, up from 379 at the end of Day 6.

The chest holds 26 rows and the chain verifies intact. Rows 11 through 26 are today's dry runs, including the first `revoke_cluster_role_binding` this project has ever planned.

No AWS resources exist. Nothing was created today.

## What Day 7 did not do

The revocation has been planned four times and executed zero times. Everything today ran in dry run, because executing a revocation needs a cluster with a real `demo-escalate` binding on it. The command itself is already unit-tested in `test_execute.py` and the four-tuple allowlist has included `revoke_cluster_role_binding` since Day 6, but nothing has yet deleted a real one. That is the first item for the next live session.

No Slack message has actually been delivered. `SLACK_WEBHOOK_URL` is still unset, and every send path was proven with injected openers rather than against Slack. The failure paths are tested more thoroughly than the success path, which is the right way round but is not the same as having seen a message arrive.

`resolve.py` is still unreachable from the command line. Second session in a row.

The duplicate `from itertools import count` on lines 24 and 25 of `triage.py`, and the `from math import floor` on line 27 that is shadowed by a local variable named `floor`, were both noticed and both left alone. I was not willing to touch them in the same edit that changed security behaviour.

The new import in `run_response.py` sits below the exit-code constants rather than in the import block, because I had not read the top of that file and would not insert into a block I could not see.

## Scope

The project is now planned at ten sessions rather than nine. Multi-model assessment was accepted as scope, and multi-cloud was accepted with a one-session budget.

Multi-model is the cheaper half and has a real reason to exist beyond the word itself. Today's replay is the argument: a single model called an active intrusion benign four times out of four. Two models of different families disagreeing is a usable signal, and "two independent judges cannot agree that this is safe" is a better reason to wake a human than any single model's stated confidence.

Multi-cloud is structurally easier than it sounds and more expensive than it looks. The Kubernetes audit event schema is identical on EKS, GKE and AKS, because it is a Kubernetes standard rather than a cloud one, so the detector, the Analyst, the Responder and the chest all work unchanged, and `kubectl` does not care which cloud it is pointed at. What differs is only the transport: CloudWatch through boto3 today, Cloud Logging on GKE, Azure Monitor on AKS. That is an adapter behind one interface. The expense is a fresh Terraform module, new credentials and billing guards, and a live attack on the new cloud, because we are not claiming a cloud works when we have never broken into it there. One session buys the seam plus one non-AWS cloud, and that should be GKE.

## What the next session is for

1. Execute a revocation for real. Stand up a cluster, create a binding, let the Responder delete it, and read the result back from the API rather than from our own tool.
2. Set a real webhook and watch one message arrive.
3. Wire `enrich()` into the command line, with `--cluster`, `--region` and `--resolve-minutes`, and report its stats in the report.
4. Decide whether `rule_override` should also cover the older floor escalations, so the ledger stops under-reporting disagreement.
5. Move witness commands outside the analysis window. Day 6's fourth finding was caused by our own verification, inside the window we were about to analyse.
