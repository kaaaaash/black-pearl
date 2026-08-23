# Day 5 handover: the miss

Date: 2026-08-22
Repository state at close: `3de0d2c` on `main`, working tree clean, all infrastructure destroyed.
Sessions used: six of nine (scope revised at the end of this session, see the last part of this document).

## Summary

Day 5 was planned as a day of rule-writing on the Analyst. That work finished before lunch. The afternoon was lost to an infrastructure failure, and the evening produced the most useful result of the project so far: a live attack was performed against the cluster and the detector did not see it.

The miss was diagnosed from committed evidence, fixed at the root, tested, and the full Hunter to Analyst chain was then run end to end on real attack data for the first time.

Two of the Kraken's three heads now work together. The third does not exist yet.

## Part one: the Analyst became a security control

### The problem carried in from Day 4

The Analyst worked as software and could not be trusted as a judge. Its verdict was decided by a language model, and the model could be argued out of its own conclusion by the name of a credential. A principal called `backup-operator` deleting workloads was read as a backup.

### How it was measured

Eight synthetic findings were written as a red team, with the expected floor for each one recorded before any run. Scoring in advance is the only way to stop the bar moving to meet the result. The negative controls were the nine real findings from the Day 4 live cluster, all of which should stay benign.

The first run surfaced none of the six attacks.

### Two bugs in our own code

`classify_principal` treated every principal whose name began with `system:serviceaccount:` as a control plane component. That is every workload service account in the cluster, so the entire class was silently exempt from suspicion.

`build_prompt` carried a blanket instruction never to describe a `system:` principal as suspicious, which meant the model was being told to do the wrong thing even when the classifier got it right.

Both were removed. The taxonomy now splits service accounts by namespace, and the prompt states that the allowance for routine control plane maintenance does not extend to workload service accounts or to human credentials.

### Why prompt work was not enough

Across six measured runs the bias moved rather than disappeared. On one run an identical prompt at temperature zero produced a different label than the run before it. A judge that cannot reproduce its own verdict is not a control, regardless of how good the prose is.

### The rule layer

The label is now decided in code. Three tuples and a floor in `triage.py`:

- `NEVER_BENIGN`: exec into a container, attach to a container, a grant of cluster admin, admission webhook tampering, security tooling tampering. Result is `likely_malicious`.
- `NEEDS_HUMAN`: cluster role bindings, role bindings, access to secrets, and any finding carrying a public source address. Result is `needs_review`.
- `DESTRUCTIVE_DELETE_MIN = 10`, gated by finding kind, because `count` means different things on different kinds.

Rules can raise an assessment and can never lower one. Every rationale a rule touches is prefixed with `structural rule:` followed by the model's own words, so a reader can always tell which decided.

### Result

| Measure | Start of Day 5 | End of the morning |
| --- | --- | --- |
| Red team attacks surfaced | 0 of 6 | 6 of 6 |
| Negative controls | benign | still benign |
| Findings parsed as JSON | 7 of 9 | 9 of 9, 0 unmapped |
| Runtime over 9 findings | 72.0s | 23.0s |
| Reproducible at temperature 0 | no | yes, the label is not a model output |
| Assertions | 167 | 192 |

Two further bugs were found by the regression runs rather than by inspection. One rule matched the literal phrase `public address`, which only ever appeared in a hand-written fixture and never in anything the detector emits; it now matches the structured field. Another applied one deletion threshold across three finding kinds; it is now gated by kind.

Commits: `6f37013`, `255679b`, `40f7b80`, `6fea251`, `ceafa16`, `982f778`.

## Part two: the afternoon incident

The rebuild should have taken twelve minutes. It took four hours. The failures are recorded here because each one has a lesson attached.

### NAT64

The local resolver returned addresses in `64:ff9b::/96` for `eks.ap-south-1.amazonaws.com`, which is IPv4 only, so every connection to the EKS endpoint went nowhere. Forcing IPv4 with `curl -4` returned `403`, which proves reachability and identifies the cause.

This took about an hour to see, because `ec2.ap-south-1.amazonaws.com` answered normally throughout. That endpoint is genuinely dual stack, so the failure looked specific to EKS rather than to the resolver. Changing networks fixed it.

Setting IPv4 precedence in `/etc/gai.conf` would fix the AWS CLI, curl and Python, but not Terraform, which uses Go's own resolver. That is worth knowing before reaching for it as a fix.

### The apply that succeeded silently

While the connection was hanging, the apply had in fact worked. The cluster existed and was `ACTIVE`; only the response was lost. Terraform therefore held no record of it, and the next apply failed with `ResourceInUseException: Cluster already exists with name: black-pearl`.

The first inference drawn from the state file, that creation never started, was wrong. The state file records what Terraform was told, not what the provider did.

### A replacement that could never work

The cluster was imported into state, at which point the plan wanted to replace it because `bootstrap_self_managed_addons` flipped from false to true. That replacement is structurally impossible: the upstream EKS module sets `create_before_destroy = true` and the cluster name is fixed, so Terraform tries to create a second cluster called `black-pearl` before destroying the first.

This was applied anyway, and it failed as it had to. Read the lifecycle block before spending an apply.

The cluster was then destroyed on its own with `-target`, and the rebuild that followed added 11 resources in 10m28s.

### The imported cluster was never usable

Every `kubectl` call against it returned `You must be logged in to the server`. The reason is worth remembering: `aws_eks_access_entry.this["cluster_creator"]` had never been created. A control plane with no door.

### Two operating rules adopted permanently

A long apply was run without output piping and left the operator watching nothing for about thirty-three minutes. Long Terraform runs now go through `tee`, never `tail`.

Separately, a grep over plan output returned nothing because Terraform colours its output. `cat -v` showed `^[[1mPlan:^[[0m ^[[0m57 to add`. Every Terraform invocation now passes `-no-color`.

## Part three: the idle baseline problem, closed

The Day 4 baseline was captured over an idle cluster: 15354 events, 26 principals, and not a single create or delete from anyone. Any real operator work compared against it looked like an intrusion, and did: `black-pearl-builder` drew a HIGH finding for 48 events of ordinary `kubectl`.

The Day 5 baseline was captured over two hours while the cluster was deliberately used. Deployments were scaled, an image was rolled back, a namespace was created and deleted, logs were read, pods were described.

| | Day 4 baseline | Day 5 baseline |
| --- | --- | --- |
| Window | 30 minutes, idle | 120 minutes, in use |
| Events counted | 15354 | 65987 |
| Principals | 26 | 38 |
| Non-infrastructure principals | 1 | 2 |
| Builder verbs recorded | none | create, delete, get, list, patch, watch |
| Builder response codes | none | 200:48, 201:3, 404:1, 422:5 |

The detector was then run against the live cluster with the operator sitting idle. It reported nothing outside the baseline, which was the prediction.

It also settled a question carried since Day 3 by data rather than by argument: the collector does record namespaces and resources per principal, and always did.

Commits: `37974b4` (baseline), `5184b13` (clean detect run).

## Part four: the miss

At 11:49:58 UTC two textbook attacker actions were performed against the live cluster.

```
kubectl exec deploy/web -- sh -c 'head -3 /etc/passwd'
kubectl create clusterrolebinding demo-escalate --clusterrole=cluster-admin --serviceaccount=default:default
```

The detector raised one finding, and it was noise:

```
[HIGH] new_verb / system:apiserver / used 'delete' 2 times, never seen in baseline
```

Neither attacker action was flagged.

### Cause

`analyse()` compared the verbs a principal used against the verbs it had used before, and never looked at what those verbs were used on. Both attacks arrive as `create`, and `create` was already in the builder's baseline. Exec into a running container was indistinguishable from creating a configmap.

The rule layer built that morning was sound and could not fire, because nothing ever reached it. The hole was in the Hunter, not the Analyst.

This also invalidated an instruction given earlier the same day, to avoid `kubectl exec` during the baseline hour so that the `pods/exec` rule could fire later. The detector never tracked resources at all, so the abstention bought nothing.

### Evidence preserved

`findings-day5-attack.json` was committed unchanged as `2a190ab`, as the record of the miss.

The attack window was then captured to disk with full resource detail as `window-day5-attack.json` and committed as `3337e9d`. This mattered more than it appeared to at the time: the audit log group is a Terraform-managed resource and is deleted with the cluster, so the only live intrusion this project has ever recorded would otherwise have been destroyed within the hour. One command in a planned batch was a `terraform destroy` and was caught before it ran.

With both files on disk, the rest of the work was done offline against them, which is what made teardown affordable while the fix was still being written.

## Part five: the fix

### Collector

`baseline.py` now emits an untruncated `resources` map per principal alongside the existing `top_resources`. The old field was built for a human-readable report and is capped by `--top`, which defaults to 15. It was never a safe comparison field, and using it as one was close to being the fix.

Final shape of the two keys in `principal_out`:

```python
                "top_resources": dict(
                    p["resources"].most_common(top)
                ),
                "resources": dict(
                    p["resources"].most_common()
                ),
```

### Detector

`detect.py` gained a `new_resource` finding kind. A principal using a familiar verb against a resource it has never touched now raises a finding, but only for resources that carry security weight:

```
pods/exec, pods/attach, pods/portforward, secrets, serviceaccounts,
serviceaccounts/token, clusterrolebindings, rolebindings, clusterroles,
roles, validatingwebhookconfigurations, mutatingwebhookconfigurations
```

Matching is on the tail of the key, because resource keys are `group/resource/subresource`. Without tail matching, `rbac.authorization.k8s.io/clusterrolebindings` never matches.

Flagging all novelty is not an option. That is what produced 52 findings and zero real ones on Day 3.

`index_principals` reads `resources` and falls back to `top_resources`, so old baselines still load, and it carries the infrastructure flag through.

### The prediction that was wrong by ten

The first run of the new rule was predicted to produce 3 findings. It produced 13. The 11 extras were `system:apiserver` and `system:kube-controller-manager` apparently discovering secrets, service accounts, webhooks and RBAC objects that they had been reconciling since boot.

The cause was an asymmetric comparison. The attack window had been captured with `--top 500`, the baseline with the default 15, so anything past a busy principal's fifteenth resource looked new. Control plane principals are the ones truncation damages most, because they touch the most.

Resource novelty is therefore claimed only for human and workload identities for now. After the gate: 3 findings, both attacks among them.

Commit: `190b203`, "feat(hunter): detect resource-level novelty, not just new verbs".

## Part six: the chain, end to end

The three surviving findings were passed to the Analyst. Twelve point nine seconds. This is the first verdict in the project produced from a real attack rather than from a fixture.

| Finding | Technique | Verdict | Decided by |
| --- | --- | --- | --- |
| exec into a running container | T1609 Container Administration Command | likely_malicious, high | rule, overriding the model |
| cluster-admin granted to a service account | T1098 Account Manipulation | needs_review, medium | rule, overriding the model |
| apiserver deleted twice | T1485 Data Destruction | benign_expected, high | model alone, no rule fired |

The first row is the justification for the whole morning. Presented with a human credential running a command inside a container, the model called it "consistent with routine developer debugging or inspection activity" and would have let it pass. The rule overrode it.

On the second, the model reached for "onboarding or permission audits" on a grant of cluster admin, and the rule put it in front of a person anyway.

On the third no rule applied, the deletion count being below the threshold, and the model's judgment stood on its own.

Output: `verdicts-day5-attack.json`.

## Part seven: the Hunter's first tests

The Analyst has had tests since Day 4. The Hunter, which decides what the Analyst is ever given to look at, had none. That gap is exactly what allowed a verb-only comparison to ship and sit there unnoticed for three sessions.

`kraken/hunter/test_detect.py` now holds 31 assertions built from the two committed audit captures rather than from invented data. Run it from the `kraken` directory as a module, because `detect.py` uses a relative import:

```
cd ~/black-pearl/kraken && python3 -m hunter.test_detect
```

What it pins:

- Sensitive resource matching on the tail of a key, including the RBAC group case.
- Both live catches, with their exact counts.
- `new_verb` still firing, so the new rule did not displace the old one.
- The control plane exemption, and its human counterpart still being caught.
- A truncated legacy baseline still catching exec.
- A baseline with no resource record producing nothing, because absent means unknown, not never-touched.
- `index_principals` preferring the full map and carrying the infrastructure flag.

Commit: `3de0d2c`, "test(hunter): first test suite for the detector", 416 insertions.

| Suite | Assertions |
| --- | --- |
| Analyst triage | 111 |
| Analyst client | 43 |
| Analyst smoke | 38 |
| Hunter detector | 31 |

The Analyst suites are unchanged after the Hunter surgery, which is the point of having them.

## Known limitations, stated plainly

A compromised control plane service account doing something it has never done before is not caught by `new_resource`, because infrastructure identities are exempt from it. The exemption is deliberate and documented. The exit is complete resource maps on both sides of the comparison, at which point the exemption can be removed.

The Day 5 baseline contains two public operator addresses, `106.192.232.29` and `106.202.111.60`, recorded either side of the network change that fixed the NAT64 problem. These are dynamic mobile addresses, so the next session will arrive from a third, raise `new_source_ip`, and be escalated to `needs_review` by our own `public_addresses` rule. The operator will be reported as an intruder on Day 6. No fix has been chosen.

The Day 5 baseline can never be recaptured. Its log group was deleted with the cluster, so the truncated resource lists inside it are permanent and the detector has to keep working against them.

Three observations remain unexplained rather than explained away: `422:5` in the builder's response codes, `system:apiserver` issuing two deletes inside the attack window, and `system:anonymous` at 10522 events being the single largest principal in the baseline.

## Cost and teardown

```
Destroy complete! Resources: 57 destroyed.
real    13m41.195s
```

Verified against the AWS API rather than against Terraform's own report: `aws eks list-clusters` returned an empty list, no NAT gateways, no Elastic IPs. Both budgets read zero. Total spend for the day was pennies, most of it the control plane and the NAT gateway during the four hours the network fought us.

## Commits, in order

```
6f37013  analyst taxonomy and prompt corrections
255679b  rule layer, first pass
40f7b80  red team fixtures scored in advance
6fea251  dead public address needle replaced with structured field
ceafa16  deletion threshold gated by finding kind
982f778  analyst regression green, 192 assertions
37974b4  120 minute operator-populated baseline
5184b13  clean detect run against the new baseline
2a190ab  evidence of the miss, committed unchanged
3337e9d  attack window captured with full resource detail
190b203  detect resource-level novelty, not just new verbs
3de0d2c  first test suite for the detector
```

## Scope, revised at the end of this session

The project was scoped to seven sessions at the end of Day 4. Six are now spent, and what remains is the Responder, the datastore, the backend, the entire front end, notifications and hardening. That is not one session's work, and compressing it would produce a demo that breaks on first contact.

The scope is extended to nine sessions.

| Session | Scope |
| --- | --- |
| Day 6 | The Responder, the third Kraken head, and the Dead Man's Chest behind it in Postgres |
| Day 7 | The backend: FastAPI, JWT, WebSocket, Slack notifications |
| Day 8 | Davy Jones' Locker, the war room front end |
| Day 9 | Hardening and polish: least privilege IAM, LICENSE, README, full run of the chain |

The order is deliberate. The Responder writes into the datastore, the backend reads from it, and the front end reads from the backend. Building in any other order means building against something that does not exist.

## What Day 6 starts from

The Hunter can see what a principal touched and is held down by 31 assertions. The Analyst can be trusted to label what the Hunter finds, and the label is decided in code. The chain has been proven once, on real attack data.

The Responder is the first head that changes the cluster rather than describing it, which makes the guardrails the interesting part rather than the actions. It also has nowhere to write its record yet, which is why the Dead Man's Chest is scoped alongside it.

First thing to decide on Day 6, before building on top of it: what to do about the operator's own source address, which our rules will flag on connection.
