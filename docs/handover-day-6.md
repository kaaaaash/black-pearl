# Black Pearl - Day 6 Handover

Date: 23 August 2026
Session: Day 6 of nine
Repository: kaaaaash/black-pearl (private), branch main
Region: ap-south-1, account 974066991644

## What Day 6 was for

Day 5 ended with the most useful failure this project has produced. A real intrusion was
simulated against a live cluster - command execution inside a running container, followed
nineteen seconds later by a grant of cluster-admin to a service account - and the detector
saw none of it. The one finding it did produce was about an unrelated control plane
component deleting things.

Day 6 had three jobs. Close that hole. Build the two pieces of the platform that had never
existed: the append-only audit ledger, and the head that actually responds. Then prove all
of it against a live cluster rather than against fixtures.

All three are done. The same two attack commands that were missed yesterday were caught
tonight, with the names of the objects they touched, and one of them was contained
automatically and sealed into a tamper-evident log.

The rest of this document is about what that sentence hides.

## The Dead Man's Chest

The ledger is a PostgreSQL schema, `db/001_chest.sql`, running against Postgres 17 in a
local container. One table, `chest.actions`, holds every decision the platform makes -
including the ones where it decides to do nothing.

Append-only is enforced at the database, not in Python. A `BEFORE INSERT` trigger computes
a SHA-256 over the row's contents concatenated with the previous row's hash, so every row
commits to its predecessor. A second trigger raises on any UPDATE, DELETE or TRUNCATE. The
application connects as `chest_writer`, a role which has been explicitly revoked those
three privileges.

That belt-and-braces arrangement matters, and we proved why. The first three tamper attempts
were all refused with `permission denied for table actions` - which means the grants
rejected them before the triggers were ever consulted. A trigger that has never refused
anything is a comment. So the grants were temporarily relaxed and the attempts repeated, and
only then did the triggers speak. Both layers are now known to work rather than assumed to.

`chest.verify_chain()` walks the table and returns the number of rows checked, the id where
the chain first breaks, and a note. Editing a sealed row's contents by hand produces
`row_hash does not match the row contents`. Editing a `prev_hash` produces `prev_hash does
not match the row before it`. Both were demonstrated against a copy.

Two commits: `504ae49` for the schema and the Python wrapper, `abb160f` for the
determinism tests. Twenty-eight assertions.

## Teaching the Hunter to name things

The Day 5 miss had two separate causes and it took most of the morning to separate them.

The first was that the detector compared verbs and resource types but never recorded which
objects were touched. It could say "this credential used pods/exec for the first time" but
not which pod. Every containment action the Responder might take needs a name, so the whole
response arm was resting on a field the pipeline did not produce.

The collector now keeps an object map per principal, but only for the twelve resource types
on the sensitive list - exec, attach, port-forward, secrets, service account tokens, the four
RBAC types, and the two webhook configuration types. Recording object names for every
resource in a cluster would balloon the baseline and gain nothing, since nobody wants to
contain a lease. This is a deliberate double gate: sensitive resource, and then the object
name.

The second cause was subtler. The baseline captured on Day 5 contained two public IP
addresses belonging to the operator, which is to say to us, sitting in the profile of the
administrative credential. Any rule keyed on new source addresses would fire on every
legitimate session from a different network. The fix was correlation rather than
suppression: a new source address is only reported when it coincides with other novelty
from the same principal in the same window. A new address on its own is now context
attached to another finding, not a finding of its own. Commit `45c6a96`.

Object identity landed in `be9dd3f`. The Hunter suite went from 43 assertions to 47.

## Moving a constant, and the thing that hid behind it

The sensitive resource list existed in two files with two definitions. Deduplicating it
looked like a five minute job and taught the most useful lesson of the day.

After the edit, a check printed `shared set 12 True`, and that looked like proof. It wasn't.
Two separate lists with the same twelve entries compare equal. The right question is whether
both modules point at the same object in memory, and asking it with `is` rather than `==`
returned False - there were still two definitions, and a future edit to one of them would
have silently diverged from the other.

This has become a standing rule. Structural claims get proven by identity, not by behaviour.
Every move of a function or constant between modules today ended with a printed `is` check,
which is how we know the audit-log resolver written this afternoon really shares the
Hunter's parsing helpers rather than carrying private copies that would drift.

A related discovery while sweeping the imports: `import profile` was sitting at the top of
`detect.py`. It was never used. It was almost certainly an editor autocomplete accident, the
third of its kind this project has hit, and it shadowed nothing today but was one namespace
collision away from being interesting.

## The Responder

The third head is four modules and roughly a hundred and thirty assertions.

`plan.py` turns verdicts into intentions. It refuses more than it accepts, on purpose. It
acts only on `likely_malicious`. It refuses when no action is mapped to the resource, when
no object name is available, when the target names a namespace but not an object, when the
namespace is one of the four protected ones, and when a blast radius cap is reached. Every
refusal carries the reason as text.

`record.py` writes decisions to the chest and validates the whole batch before the first
write, so a malformed decision in position four cannot leave three orphaned rows behind. It
deliberately does not catch the unavailable-chest error. If the ledger cannot be reached,
the run fails loudly rather than acting without a record.

`execute.py` is the only module that touches the cluster, and it is off by default. The
kill switch is an environment variable, `RESPONDER_ENABLED`, which must equal `yes`. It is
not set in `.env` and never will be - it is passed per invocation, by a human, on the
command line. Four actions are implemented: label a pod as quarantined, delete a pod,
revoke a cluster role binding, cordon a node.

`run_response.py` is the entry point, and it makes one decision worth defending. Planning is
recorded before execution is attempted. An audit trail that only records completed actions
is useless for exactly the incident where the tool was interrupted halfway through. Tonight's
ledger shows the plan at row 6 and the outcome at row 10; if the process had been killed
between them, the record would still show what this platform intended to do and to what.

Commits `f0c0ebe`, `cb26d83`, `dee8cef`, `5eb7859`, and the target resolver in `5b24dd6`.

## Two mistakes of mine that are worth writing down

The first was an empty file pushed to main. I chained a commit behind a test run in the same
batch without waiting to read the run's output. The run failed - the fixture it needed had
never been saved to disk - and the commit went ahead anyway and pushed a zero-byte JSON file
to the remote. `git show --stat` showed `verdicts-with-targets.json | 0` and I had been
asserting two batches earlier that I had stopped doing this exact thing.

Fixed forward with `eca1d64`, no history rewriting. The rule now is absolute: a commit never
shares a batch with the run that validates what it commits.

The second was worse in kind. The list of actions the Responder is permitted to execute was
built by deriving it from another mapping:

```python
ALLOWED_ACTIONS = tuple(sorted(set(RESOURCE_ACTIONS.values()))) + ("cordon_node",)
```

That produced three entries. `delete_pod` was missing, because no resource mapped to it -
so an action that was fully implemented and tested would have been refused at execution
time, silently, as though it had never been written. It was caught only because the derived
constant was printed and read.

The allowlist is now four literal strings. A security boundary that is computed is a
security boundary that can be computed wrongly, and the failure mode is a capability that
quietly does not exist.

## The live proof

Cluster five went up at 3:38 PM: fifty-seven resources, three t3.micro nodes across two
availability zones, Falco on all three, four workloads in two namespaces.

Then the cluster was left alone for two hours with a traffic loop doing nothing but `get`
and `list`. The loop deliberately never execs into a pod and never touches cluster role
bindings. That restraint is the whole point: training the baseline on the attack would make
the attack unremarkable, which is the Day 4 idle-baseline problem approached from the
opposite side.

The baseline covered 120 minutes, 66,200 counted events, 33 principals. Leases accounted
for 54 percent of all traffic, consistent with Day 3 and Day 4. It is the first baseline in
this project's history to carry an object map, and the builder's map was empty - correct,
because the loop never touched anything sensitive.

Before attacking, the control experiment: detect a fifteen minute window of ordinary traffic
against that baseline. Result, `findings 0`. A detector that alarms on a quiet cluster is
worthless regardless of how well it catches intrusions, and that was the Day 3 disaster -
fifty-two findings, none real.

Then the same two commands that were missed yesterday. Exec at 12:36:37 UTC, cluster-admin
binding at 12:36:56 UTC.

The Hunter returned four findings. The two that matter:

```
high new_resource builder pods/exec ['default/web-87d449f7d-w8sp9']
high new_resource builder clusterrolebindings ['cluster-scoped/demo-escalate']
```

Which pod was exec'd into was chosen by kubectl, not by us, and was not known before the
run. The audit log supplied it, the Hunter recorded it, the Analyst carried it, the planner
selected it, and a live `kubectl label` landed on it. Nothing in that chain guessed.

The Responder ran in dry run first: one action planned, three refusals. Then with the kill
switch on:

```
succeeded label_pod_quarantined default/web-87d449f7d-w8sp9 pod/web-87d449f7d-w8sp9 labeled
chest: 10 rows checked, chain intact
```

The cluster confirmed it independently. `quarantine=true` on that pod and on neither of the
other two. The chain verified after the write, read back through the role that cannot update
or delete.

Teardown was checked against the AWS API rather than Terraform's report, because on Day 5
Terraform was confident about a cluster that was still running. No clusters, no NAT
gateways, no elastic IPs, no instances, no non-default VPCs.

## Four things tonight got wrong

These belong in the record with the same weight as the success.

**The language model waved the attack through.** Both times. On the exec finding it wrote
that the activity was "consistent with routine container administration tasks rather than
discovery or privilege escalation." On the cluster-admin grant it wrote that "the activity
is benign because the principal is a human user." The `likely_malicious` and `needs_review`
labels came entirely from the deterministic rule layer written on Day 4, which forces a
floor for things that are never benign regardless of what the model says. Remove that layer
and this intrusion is filed as normal developer activity in seven seconds.

This is the fourth separate occasion on which this model's prose has contradicted its own
label. The honest description of the architecture is no longer "an LLM analyst with a safety
net." The rule layer is the detector. The model supplies readable narrative and a technique
mapping, and it must not be trusted with the verdict.

**The dangerous half of the attack was not contained.** The binding came back as
`needs_review`, and the planner only acts on `likely_malicious`, so `demo-escalate` was
still granting cluster-admin to the default service account when the cluster was destroyed.
A pod got quarantined; a privilege escalation did not get revoked. The containment worked
and it contained the lesser problem.

**Our own verification contaminated the evidence.** One of the four findings was a new `get`
verb, caused by the commands run to confirm the attack had worked. The detector was correct -
the loop only ever used `list`, so `get` was genuinely novel for that credential - but the
cause was us, inside the window we were about to analyse. Verification commands belong
outside the analysis window.

**The baseline was thin.** The builder credential's entire two-hour history was
`{'list': 1208}`. Against a profile that narrow, `create` is novel by default. Day 5's
baseline had six verbs for the same credential, which made yesterday's miss a harder test
than tonight's catch. Tonight proves the target ladder and the response arm end to end. It
does not prove the detector against a realistic baseline, and nobody should read it as
though it does.

## State at end of Day 6

All three heads of the Kraken exist, are wired to each other, and have been run against a
real intrusion. The ledger is append-only and verified. The response arm is behind a kill
switch that is off unless a human turns it on for a single invocation.

Nine test suites, 379 assertions, all green: Responder plan 34, record 19, execute 33,
resolve 26, Hunter 47, Chest 28, Analyst 111, 43 and 38.

Evidence committed and pushed, because CloudWatch logs die with the cluster and these files
are the only surviving record: the baseline, the attack window, the findings, the verdicts,
and both response runs.

Not built yet: the FastAPI backend and the war room interface. Those are the remaining
chapters, and the platform now has something worth putting a front end on.

## What Day 7 is for

The first item is not a feature. The escalation that went uncontained tonight is a design
question about who gets to veto a containment decision, and it needs answering before more
surface area is added. Options are a hard rule that cluster-admin grants are always
actionable, or a separate confidence path where the rule layer can act without the model's
agreement.

After that: notifications, so a human learns about a quarantine without reading a database;
the backend and the war room; and a baseline built from something that looks more like real
workload traffic than a loop of read-only calls.
