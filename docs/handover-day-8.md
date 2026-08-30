# Black Pearl, Day 8 handover

Date: 30 August 2026
Session: eight of ten
Cluster: black-pearl, EKS ID 965A4629A1C497730690D1CE3A5562F9, ap-south-1
Cost: roughly one dollar fifty, all of it control plane and NAT gateway time

## What this session was for

Day 7 closed a real hole in the Analyst, but it closed it in a dry run. Three debts had been
carried for two sessions and none of them could be paid without a live cluster:

1. The revocation had been planned four times and executed zero times.
2. The Slack notifier had been built and tested entirely against injected fakes. No message had
   ever been sent.
3. Every claim about containment had been verified by reading our own report.

All three are now paid. The revocation ran three times for real, a message reached Slack with
status 200, and the containment was confirmed by asking the Kubernetes API rather than by
trusting the tool that performed it.

## What we actually did

### Housekeeping first

Batch sixteen from Day 7 was issued and never pasted back, which is the same shape as the Day 6
uncertainty that sat unresolved for a week. It turned out to have landed: commit 8266b14 wired
the notifier into the response run. But `docs/handover-day-7.md` was sitting untracked, because
the commit ran before the copy that produced it. Fixed in 580f7fa.

That same commit removed something that had been hiding since Day 0. `git status` reported
`M kraken/analyst/__pycache__/triage.cpython-314.pyc` - a modified marker, not an untracked one.
A compiled Python artifact was tracked in the repository despite `__pycache__/` being in
`.gitignore` since the first session. Git does not ignore files it is already tracking. One got in
before the rule existed and had been changing on every edit to `triage.py` ever since.

### A free proof we had not thought to ask for

The chest container had been stopped for 22 hours. On restart, `verify_chain()` returned 26 rows,
chain intact. Every previous verification had run inside the same process lifetime that wrote the
rows. This is the first time the ledger has been asked to prove itself across the machine going
away, and it did.

### Cluster six

`terraform plan` returned exactly 57 to add, 0 to change, 0 to destroy. That number matters
because on Day 5 a leftover cluster in state turned into a 409 and cost an hour. Apply took
about fifteen minutes, three t3.micro nodes came up Ready, prefix delegation and CoreDNS healthy.

Falco was deliberately not installed this session. Nothing in the chain reads from it - detection
runs entirely off the audit log - and it was already proven end to end on Day 1 and Day 6.

### The baseline, and an honest compromise

Thirty minutes instead of Day 6's hundred and twenty, at the Captain's call. The tradeoff was
stated before the capture, not after: a short baseline sees less periodic behaviour, so the
detector will raise extra findings for normal things that simply had not happened yet. That is
acceptable on a session whose purpose is the execution path rather than detector precision.

Result: 16963 events read, 15899 counted at ResponseComplete, 27 principals, 25 flagged
infrastructure. Familiar shapes - `coordination.k8s.io/leases` at 8591 dominating everything as
it has since Day 3, `system:anonymous` at 2519 still unexplained, 370 responses with status 404
that nobody has accounted for.

### The check that could have wasted the whole evening

There were 12 `clusterrolebindings` events in the baseline window. If any belonged to
`black-pearl-builder`, then creating a cluster-admin binding would no longer be a new resource for
that principal, `new_resource` would never fire, and the entire session would have produced
nothing to respond to.

So we read the baseline before attacking rather than after. The builder had exactly one verb,
`list`, against three resources: `pods`, `nodes`, `apps/deployments`. Neither `pods/exec` nor
`clusterrolebindings` present.

That check also corrected something I had claimed an hour earlier. The read-only traffic loop was
supposed to teach the baseline that the builder performing `get` is ordinary, defusing the Day 6
observer effect. It did not. `kubectl get pods -A` is a **list** operation to the API server, not
a get. The loop taught `list` and nothing else, so any real `get` still registers as a new verb.

### The attack

Unchanged from Days 5 and 6 so the evidence is comparable across three sessions:

    kubectl exec deploy/web -- sh -c 'head -3 /etc/passwd'
    kubectl create clusterrolebinding demo-escalate --clusterrole=cluster-admin --serviceaccount=default:default

Binding created at 12:58:49Z. From that moment the default service account in the default
namespace held cluster-admin.

### Detection

Five minute window, 2503 events, 4 findings, 2 high and 2 medium. The prediction was written down
before the run and matched on every line, including the `new_verb get` that the traffic loop had
failed to defuse.

    high    new_resource  pods/exec                                     ['default/web-76bc76d7dc-484xr']
    high    new_resource  rbac.authorization.k8s.io/clusterrolebindings  ['cluster-scoped/demo-escalate']
    medium  new_verb      create
    medium  new_verb      get

### Ordering the evidence so we did not contaminate it

The binding had to be photographed before it was deleted, or the deletion would prove nothing.
But looking at it with kubectl is exactly the kind of witness command that polluted Day 6's
analysis window.

The resolution was ordering. The detector writes its window to a file first; every witness command
happens after that. Once the file is on disk the cluster can be poked freely, because the evidence
is already frozen. `evidence-day8-binding-before.yaml` holds fifteen lines of live cluster-admin
grant - uid 7ba1b1a0-bb0e-48eb-a3b5-26923b8ede79, roleRef ClusterRole/cluster-admin, subject
`system:serviceaccount:default:default`. `evidence-day8-binding-after.txt` holds one line of
NotFound.

### A format change that had been invisible

The findings printer failed with `TypeError: string indices must be integers`. The file is a dict
with four keys - `baseline_window`, `current_window`, `findings`, `generated_at` - and `len()`
returning 4, the exact number of findings, is what made it look fine.

Day 6's findings file, by contrast, is a bare list. The detector's output format grew a header at
some point between those sessions and no printer written since had noticed.

This was a false alarm in the end. `run_triage.py` line 28 already accepts either shape:
"Read a findings file, accepting either a bare list or detect.py's object." Past-me handled it and
present-me forgot. Four minutes spent, one documented fact gained, no fix needed.

### The Analyst, for the third time

15.1 seconds. The model assessed **all four findings as benign_expected**, including the file read
inside the container and the grant of cluster-admin. Its own prose argued against its label again:

"the principal is a human user credential; executing commands in running containers is the
ordinary job function for a builder user"

Both escalations came from the rule layer. The `pods/exec` floor produced one. The authority
override built on Day 7 produced the other, and stamped the disagreement into the verdict as
`rule_override: true, model_assessment: benign_expected`.

Day 6, Day 7, Day 8. Nine chances across three sessions. **The model has never once independently
flagged a live intrusion in this project.** That is now the most load-bearing measurement we own,
and it is the argument for the second-opinion work in the next session - not because a second model
will be right, but because two independent judges disagreeing is a signal neither produces alone.

### The first real containment

Run 8fe10476-f401-496c-8f57-cdb04f12f7ae, mode execute, kill switch supplied per invocation.

    succeeded  label_pod_quarantined        default/web-76bc76d7dc-484xr  pod/web-76bc76d7dc-484xr labeled
    succeeded  revoke_cluster_role_binding  cluster-scoped/demo-escalate  clusterrolebinding "demo-escalate" deleted

Then, from the cluster rather than from our report:

    Error from server (NotFound): clusterrolebindings.rbac.authorization.k8s.io "demo-escalate" not found

The quarantined pod carried `quarantine=true`. Its neighbour did not, so the containment was
surgical rather than a blanket. Chest 26 to 32 rows, chain intact.

One prediction was wrong. I said the ledger would go 26 to 30. It went to 32, because planned
decisions and execution results are written as separate rows - four for the plan, two for the
outcomes. The ledger is more complete than my mental model of it was.

### The notifier, and what silence proved

The first execute run printed no Slack line at all. Not a failure, total silence, which is the
signature of `notify` finding no webhook configured. The webhook was genuinely absent from `.env`.

That silence was worth something. The containment completed, the ledger sealed, exit code 0. The
announcement is not load-bearing, which is the correct architecture for the least important step
in the chain, and it was proven live rather than in a test.

### An accident that found a real limitation

A second execute run went ahead before the webhook existed. The pod was still labelled from the
first run, so kubectl correctly did nothing:

    succeeded  label_pod_quarantined  default/web-76bc76d7dc-484xr  pod/web-76bc76d7dc-484xr not labeled

`not labeled`, recorded as `succeeded`. Defensible - the desired state holds either way, and this
is how idempotent tooling should behave. But the ledger now contains a row that reads as though
containment was performed when nothing changed. **An auditor cannot distinguish "we contained
this" from "this was already contained."** That is precisely the ambiguity an append-only ledger
exists to eliminate.

### The true run

A blank Slack app, incoming webhooks activated, one webhook scoped to one channel. 81 characters,
host hooks.slack.com, into `.env` and nowhere else. Verified present without ever being printed -
length and hostname only, the same discipline applied to the AWS key incident on Day 0.

The binding was recreated and the quarantine label stripped first, so both actions had genuine
work to do and the run would not repeat the idempotency artefact.

Run eba26307-b8e5-42bd-87fc-b68d5eb2e53b:

    succeeded  label_pod_quarantined        pod/web-76bc76d7dc-484xr labeled
    succeeded  revoke_cluster_role_binding  clusterrolebinding "demo-escalate" deleted
    chest: 44 rows checked, chain intact
    slack: slack accepted the message, status 200
    exit 0

Every path in the system has now run for real at least once.

### Teardown

57 destroyed, matching 57 added. Then five independent AWS API queries - clusters, NAT gateways,
elastic IPs, running instances, non-default VPCs - all empty. Terraform's word is not proof; that
lesson was learned on Day 5 when a state file described a reality that did not exist.

Evidence was committed to the remote before anything was destroyed. 617c360 and 896fe05.

## Commits

    580f7fa  docs(day7): handover, and stop tracking compiled python
    617c360  evidence(day8): live containment executed, the cluster admin binding was revoked and verified against the cluster
    896fe05  evidence(day8): the announcement path proven live, slack accepted the run report

## Known gaps opened today

1. **The announcement is not auditable.** The run report's top level keys are `chain`, `decisions`,
   `mode`, `results`, `run_id`. Whether a human was told is printed to the terminal and then lost.
   Every action and refusal is auditable; the notification is not. Deliberately not patched under
   time pressure with a cluster running, because it means editing the payload block in
   `run_response.py` and blind inserts into unread code is how an `if` body got dedented on Day 6.

2. **`succeeded` conflates acting with finding the work already done.** See the `not labeled` row.

3. **The traffic loop teaches `list`, never `get`.** Witness commands are still visible to the
   detector as new-verb activity. Ordering protects the evidence but does not remove the noise.

## Carried into Day 9

1. Second model behind the abstraction in `client.py`. Disagreement between two independent judges
   becomes its own escalation signal. Today's replay is the argument: one model, nine chances,
   zero catches.
2. Record the announcement outcome in the run report.
3. Distinguish containment performed from containment already in place.
4. Wire `enrich()` into the CLI. Third session running that `resolve.py` is unreachable from the
   command line.
5. Widen `rule_override` to cover the older `NEVER_BENIGN` floor escalations, so the ledger stops
   under-reporting disagreement.
6. Tidy `triage.py`'s imports - the duplicate `from itertools import count` on lines 24 and 25, and
   the shadowed `from math import floor` on 27.
7. Rung three, principal-level actions, and rung four, written refusal. Both still owed.
8. Determine whether EKS's default audit policy records request bodies for RBAC writes. If it does,
   the detector can record the granted role name, and the dead `cluster-admin` needle becomes live.

## Day 8 scorecard

    Revocation executed for real                     yes, three times
    Containment verified against the cluster API      yes
    Slack message delivered                           yes, status 200
    Ledger rows                                       26 to 44, chain intact throughout
    Chain verified across a container restart         yes, first time
    Suites green                                      456 assertions, eleven suites, unchanged
    Model caught the intrusion unaided                no, third consecutive session
    AWS resources remaining                           none, verified by API
