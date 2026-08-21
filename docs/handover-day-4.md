# Black Pearl, Day 4 handover

Date: 21 August 2026. Session ran roughly 17:00 to 19:40 IST.
Cluster live 17:53 to 19:38 IST, about one hour forty-five minutes of billing.

Nine days passed between Day 3 and Day 4. Nothing decayed. The teardown held, both budgets read 0.00, the Day 3 commit was still pushed, and both the Day 3 baseline and handover were byte for byte intact. The cost of the gap was zero.

## What Day 4 was for

Building the Analyst, the second of the Kraken's three heads. The Hunter finds anomalies. The Analyst decides which ones matter and maps them to MITRE ATT&CK. The Responder, still unbuilt, will act on that.

The short version: the Analyst works as software and is not yet trustworthy as a judge. Every mechanical part does what it should. The judgement it produces is not yet better than a coin weighted toward whatever the prompt last emphasised.

## The model decision

Two candidates on NVIDIA's free tier.

| | Nemotron 3.5 Lightning 30B | Nemotron 3 Ultra 550B |
| --- | --- | --- |
| Intelligence index | 24 | 38 |
| Throughput | 309 tok/s | 126 tok/s |
| Time to first token | 1.14s | 1.98s |
| Context | 1M | 262k |
| Cost per 1M tokens | 0.07 | 0.53 |

Lightning was chosen. Triage is a small, highly structured task: read one finding, pick from a handful of offered techniques, answer in JSON. That is a format compliance problem more than a reasoning problem, and speed matters because findings arrive in batches. The free tier allows about 40 requests per minute and is licensed for development and evaluation only, not production.

The intelligence gap is the open question. Day 4 gave the first real evidence on whether 24 is enough, and the answer is not clean.

## The thinking mode discovery

The first credential smoke test asked the model to reply with the single word READY. It came back with "Here's a thinking process:" cut off mid sentence, after 5.04 seconds and 16 completion tokens.

The model reasons by default and writes that reasoning into the content field rather than into a separate field. So a caller asking for one word receives the first 16 tokens of an internal monologue and never reaches the answer.

The fix is one key in the request body, chat_template_kwargs with enable_thinking set to false.

Same prompt afterwards: the reply was READY, in 0.94 seconds, 3 completion tokens. Five and a half times faster and correct instead of truncated.

This is worth remembering because nothing about it looked like a bug. There was no error, no non-200 status, no exception. A working API returned a successful response containing the wrong thing.

## The infrastructure

The rebuild was uneventful, which is the point. All seven locked providers were reused byte identically after nine days. The plan came back 57 to add and 0 to destroy, and the apply matched.

Prefix delegation survived a third rebuild with no intervention: all three nodes reported MAXPODS 17 against the stock value of 4. That configuration has now held across three separately created clusters and can be treated as settled.

Three things changed underneath us during the gap, none of which broke anything: the AMI moved from AL2023.12.20260727 to AL2023.12.20260817, the kernel from 6.12.94 to 6.12.100, and the EKS build from eks-254016e to eks-b3f9404. Worth noting because Falco's modern eBPF driver compiles against the running kernel, and it worked on the new one without complaint.

One genuine difference: two of the three nodes landed in 10.0.2.x this time, where Day 3 had two in 10.0.1.x. Node addresses are assigned per rebuild and nothing should ever depend on their distribution.

## The detection experiment, and what it settled

Day 3 ended with an unresolved question. The detector had produced 52 findings with no real threats behind them, and the fixes brought that to 1. But three changes had been made at once and the drop could not be attributed to any of them individually.

Day 4 ran the experiment properly. Two detect runs against the same baseline, the same code, and one variable changed: which thirty minutes the window covered.

| Window | Covers | Findings |
| --- | --- | --- |
| 12:14 to 12:44 | Cluster creation and bootstrap | 33 |
| 12:40 to 13:10 | Entirely after bootstrap | 4 |

The detector was never the problem. The window was. Four of five predictions about which findings would survive held, including the important one: not a single new_source_ip false positive, where on Day 3 those had been 47 of 52.

The prediction that failed was mine, and it failed twice over. I had said the dirty window would produce findings in the low single digits. It produced 33. I had also said two specific survivors were worth chasing, and both vanished on the clean rerun. One was an anomaly on a principal that had not even been active during the window, which I would have known had I checked rather than reasoned.

The underlying error is worth writing down plainly. My instruction had been to wait about twenty minutes after apply before running detection. A lookback window reaches backwards, so a thirty minute window run twenty minutes after apply still contains the cluster's birth. I set a settling time shorter than the window it was meant to protect.

## The baseline problem, now proven

The Day 4 baseline was captured on a thirty minute window over an idle cluster. It contains 15354 events across 26 principals, zero create events, zero delete events, and exactly one identity that is not infrastructure.

A later run against that baseline produced 9 findings. Four were HIGH unknown_principal on kube-system controllers: daemon-set-controller, root-ca-cert-publisher, service-account-controller. None of them were absent from the cluster during the baseline. They were asleep. Nothing was being created, so they had nothing to do, and the moment real work happened they looked brand new.

Eight of those nine findings are artifacts of the baseline, not of the detector. The lesson is short: a baseline of an idle cluster is not a baseline of normal. It must be captured while someone is actually working, or every ordinary action tomorrow reads as an intrusion.

## What the Analyst is

Four files, all standard library only, no third party dependencies. That choice traces directly to Day 3, where a pip install failed silently during a wifi outage and produced a missing module error much later, in a place that looked unrelated.

- client.py, the transport. Four attempts, backoff at 2, 6 and 15 seconds, 90 second timeout. Retries 429 and 5xx and connection failures. Refuses to retry 401 and 404, because a bad key or a wrong model name will not be fixed by waiting.
- triage.py, the judgement. A closed table of ten MITRE techniques, each verified against attack.mitre.org rather than recalled. Candidate techniques are selected per finding kind, and the model may only choose from the candidates it was offered.
- run_triage.py, the runner. Loads findings, orders them worst first, prints a report and writes verdicts as JSON.
- smoke_test.py, the credential check. Confirms the key works and reports latency and token counts before anything else runs.

The guardrail worth naming: the model does not get to invent a technique. If it returns an identifier that was not in the offered candidate list, the verdict is discarded and recorded as unclassified. A wrong mapping stated confidently is more damaging than an admitted gap.

Severity is also not the model's to set. The detector owns it. The Analyst adds interpretation on top of a fact it cannot overwrite.

## What the Analyst got wrong, in order

The first live run produced four valid verdicts with no crashes. It also exposed six defects, all of which are now fixed.

1. Every verdict named its subject as None. The code read a field called subject; the detector emits principal. The two had never been compared against a real finding.
2. All four verdicts came back needs_review at medium confidence. Zero discrimination. The Analyst added nothing whatever to the detector's output.
3. The model twice described eks:kms-storage-migrator as a non-system identity. It is a control plane component sitting in the baseline with 265 events.
4. Rationales were cut mid word, ending on things like "outside expected patt".
5. Two of the three resource hint lookups read fields that do not exist in a real finding. That mapping layer had been written against invented fixtures.
6. Verb detection read a singular key. unknown_principal findings carry a plural list. A finding containing a delete would have been mapped to Discovery rather than Data Destruction, which is the difference between reconnaissance and destruction.

Defect 6 is the one to remember. It never fired, because the two verb findings that happened to arrive used the singular spelling. It would have fired on the first genuinely destructive finding, and it would have understated it.

Defects 1, 5 and 6 share a single cause: code written against fixtures I made up, never once run against a real finding. That is the same mistake as Day 3, where invented baseline fixtures hid a real bug for a full day.

## The overcorrection

Fixing defect 2 meant telling the model not to default to needs_review, and giving it a stated classification of what kind of identity it was looking at.

It worked, and then it worked too well.

| Run | Verdicts | Result |
| --- | --- | --- |
| First | 4 | 4 needs_review, medium |
| After the prompt fix | 4 | 3 benign_expected at high confidence |
| Against 9 findings | 9 | 7 benign_expected at high confidence |

The first version hedged on everything. The second approves everything. Neither is judgement. I moved the bias rather than removing it.

And the sample cannot tell us which is right, because every finding ever shown to this thing has been benign. The prompt was tuned on an all negative sample and then measured against that same sample. Zero likely malicious means nothing when nothing malicious has ever been presented.

This matters more than a tuning wobble. T1078.004, Valid Accounts: Cloud Accounts, is in the technique table precisely because the realistic attack on EKS is a stolen control plane or node credential. Such an attacker's traffic looks exactly like an infrastructure principal doing something slightly new, and the prompt now states as fact that infrastructure principals are routine.

The fix applied is structural rather than another round of prompt wording: unknown_principal findings can no longer be assigned high confidence at all. An identity with no recorded history offers nothing to be confident about. The model may still call it expected, but it says so as an opinion.

The fix still needed is a red team fixture set. Until the Analyst has been shown findings where likely_malicious is the correct answer, its accuracy is unmeasured.

## Reliability of the model output

Across nine findings, two replies could not be parsed.

One was invalid JSON from a literal newline inside a string value. One was not JSON at all. Both fell back to unclassified, which is the designed behaviour and meant no crash, but both lost their verdict.

The second failure landed on the single most important finding in the batch: the only human credential in the set, 48 events including a pod create and a pod delete. The one finding that most needed a considered answer was the one thrown away.

Three fixes:

- Parse with strict set to false, which accepts control characters inside strings. A rationale that wraps onto a second line is a formatting quirk, not grounds to discard a verdict.
- One re-ask on a parse failure, with a short instruction explaining what went wrong. One wasted request is cheaper than losing a finding.
- Retry read timeouts. urlopen raises TimeoutError, which is a sibling of URLError rather than a subclass, so timeouts were escaping the retry loop entirely and burning the full 90 seconds without a single retry. That alone accounted for a run taking 110 seconds instead of 19.

## A reporting gap worth fixing before Day 5

A pod was created and deleted deliberately, to see whether the detector would catch it. It did, but not in the way predicted.

When a principal is entirely absent from the baseline, detect.py emits unknown_principal and never runs the per verb comparison, because there are no baseline verbs to compare against. So the delete is present in the finding's verbs list in the JSON, and the printed report shows only 48 events.

A previously unseen identity deleting things is reported to a human as a bare event count. The data is right there and unreported, which is the more dangerous kind of gap.

## Still open

The missing event floors. unknown_principal and new_verb both fire on a single event. On Day 3 a floor was added to rare_verb_spike and not to its two siblings. A floor of five would take a clean run from four findings to two. Deliberately not patched on Day 4, because changing floors and window together would have made the result unattributable, which is exactly the mistake Day 3 made.

The Falco prediction that failed. Falco was installed after the baseline was captured, so its service account should have surfaced as an unknown principal. It did not appear at all. Falco reads syscalls through eBPF and pulls its rules from an OCI registry, so it barely touches the Kubernetes API. The prediction assumed a workload's presence implies API traffic. It does not. This also retires a worry carried out of Day 3 about Falco's small event count being a future false positive risk.

The scope question. Four of seven planned days have gone to one of the three Kraken heads. The Responder, the backend, the datastore and the war room UI are all untouched. Given that nine calendar days passed inside Day 4's own gap, the plan is more honestly read as seven sessions than seven days, but that needs deciding rather than assuming.

Smaller items: the IAM user still holds AdministratorAccess and should be narrowed. There is no LICENSE file. Falco is installed by hand and does not survive teardown, so it could reasonably move into Terraform. The NAT gateway is about a dollar a day and may not be needed.

## Facts worth keeping

Cluster black-pearl, region ap-south-1, Kubernetes v1.33.13-eks-b3f9404, three t3.micro nodes, MAXPODS 17 each. Destroyed at the end of the session, 57 resources.

The baselines are committed rather than ignored, which reverses an earlier decision. CloudWatch keeps audit logs for seven days and the clusters that produced them no longer exist, so those files are not reproducible. Forty eight kilobytes of evidence that cannot be regenerated is worth committing even though generated files normally are not.

Measured latency: thinking enabled, 5.04s and a truncated answer. Thinking disabled, 0.94s and a correct one. Four findings triaged in 18.6s, about 4.6s each, comfortably inside the rate limit.

Event rates now agree across two independent clusters at roughly 500 events per minute, against Day 2's 242. Day 2's window was three hours and averaged across quiet stretches, which is the likely explanation but is not yet proven. Lease traffic remains the dominant share at 54 to 56 percent of all audit events and should probably be modelled separately.

Tests: 167 assertions across three suites, 86 for triage, 43 for the client and runner, 38 for the smoke test. Every one runs without a network or an API key.

## What Day 5 should start with

Capture a baseline while deliberately doing ordinary operator work, so that normal includes a human being. Then add the event floors, as a single change, and measure it against that baseline alone.

Then build the red team fixtures, because until the Analyst has seen something truly malicious, nothing it says about malice can be believed.
