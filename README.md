<p align="center">
  <img src="docs/images/logo.png" alt="Black Pearl" width="220">
</p>

# Black Pearl

**Cloud security operations for Kubernetes.**
Detect. Explain. Respond. Remember.

Live preview: [black-pearl-brown.vercel.app](https://black-pearl-brown.vercel.app/)
Case study: [34 chapters on Google Drive](https://drive.google.com/drive/folders/16xpbEFO2NyhaoFtdme_69bFnyjVSdDds?usp=sharing)

![Black Pearl landing page](docs/images/landing.png)

---

## The idea

Most security tools stop at the alert. A red badge shows up, and you are left to rebuild what happened, why it matters, and what the system did about it.

Black Pearl keeps the whole chain: signal, context, decision, action, evidence. An operator can see what changed, and later prove what followed.

Security starts after authentication, not instead of it. Assume breach, but do not assume every anomaly is malicious.

---

## How it works

Four parts. Each one hands evidence to the next.

| Stage | Name | What it does |
|---|---|---|
| Detect | Hunter | Reads a bounded Kubernetes audit window, builds a baseline of principals, resources and verbs, and flags what is new |
| Explain | Analyst | Adds assessment and technique context to each finding. The model's opinion is stored separately from the rule evidence |
| Respond | Responder | Plans an action. Dry-run by default. Cluster changes need an explicit execute mode and a per-invocation kill switch |
| Remember | Dead Man's Chest | Append-only response ledger with a database-computed hash chain and a `verify_chain()` check |

A finding is not a verdict. A plan is not an outcome. A tool's success message is not proof.

---

## The run that tested it

One controlled exercise on a live EKS cluster in `ap-south-1`.

A builder identity ran a command inside a web pod, then created a ClusterRoleBinding granting `cluster-admin` to the default service account. The expected findings were written down before the run and compared after.

| Measure | Result |
|---|---|
| Baseline window | 30 minutes |
| Attack window | 5 minutes |
| Events read | 2,503 |
| Findings | 4 (2 high: new `pods/exec`, new cluster-scoped ClusterRoleBinding. 2 medium: new `create` and `get` verbs) |
| Responder actions | 2 (quarantine label on the target pod, delete the escalation binding) |
| Independent check | Binding returned `NotFound`. Target pod carried `quarantine=true`, its neighbor did not |
| Chest | 44 rows checked, chain intact, including after a database container restart |
| Notification | Slack accepted the incident post, HTTP 200 |
| Teardown | 57 Terraform resources destroyed, 5 AWS queries returned empty |
| Cost | Roughly USD 1.50 for the session |

These are numbers from one run. They are not a detection rate, a false-positive rate or a performance claim.

---

## What broke

The most useful result was an uncomfortable one.

Across Day 6, Day 7 and Day 8, the model assessed all nine live-attack findings as `benign_expected`. The escalations came from the rule layer: explicit severity floors and authority overrides. Because the model's label is kept as a separate opinion, it never suppressed the rule-layer escalation.

Other things the build recorded:

- A traffic loop meant to teach `get` taught `list`, because `kubectl get pods` is served as a list operation. Operator commands become detector-visible activity.
- A 30-minute baseline sees less periodic behavior than a 120-minute one. That trade-off was written down before capture.
- The ledger recorded "not labeled" as succeeded even when no new label was applied. Outcome vocabulary needs to separate applied, already satisfied, refused, failed and verified.

---

## What this proves, and what it does not

**Proves**

- A Kubernetes audit window can surface a deliberately introduced privilege escalation
- Rule-layer controls can override a model's benign assessment
- Guarded response can quarantine a workload and revoke a binding
- The result can be checked directly against the cluster
- A hash-linked record can be verified after a restart
- The exercise environment can be torn down and independently checked

**Does not prove**

- Generalized detection performance
- Multi-cloud production readiness. One GCP run is not a repeatable adapter
- Safe operation at arbitrary scale
- Protection against an administrator who can rewrite both the database and its verification material

A hash chain makes edits detectable. It does not prevent deletion, prove a source event was true, or give non-repudiation on its own.

---

## Architecture

| Layer | What lives there |
|---|---|
| Infrastructure | Terraform for the AWS and EKS exercise environment |
| Kraken | The security workflow: Hunter, Analyst, Responder |
| Persistence | Dead Man's Chest, the append-only ledger |
| Console | React and Vite operator interface |

**Local snapshot API.** Optional. Loopback-bound, GET-only, uses a separate read-only database role, and never hands database credentials to the browser. It does not run Hunter, Analyst or Responder. Do not expose it to a network: there is no production authentication, authorization, rate limiting, monitoring or secret management.

**Operator console.** Overview, threat intelligence, investigations, response, evidence, infrastructure and settings. Data is labeled as recorded or illustrative wherever no live source exists.

A browser dashboard is not a collector. A local snapshot API is not a control plane.

![Operator console overview](docs/images/console-overview.png)

The overview shows the recorded EKS incident: 2,503 audit events, 4 findings, 2 actions, 44 ledger rows.

![Dead Man's Chest event history](docs/images/dead-mans-chest.png)

Dead Man's Chest keeps the event history for the run: what was detected, what was decided, what was done, and the integrity check.

---

## Preview, not a live service

The deployed site is a product preview.

- No AWS or Google Cloud account is connected to the deployed site
- The console shows recorded evidence from the AWS and EKS exercise, labeled as not live
- Google sign-in confirms a browser identity for the tab. It does not create an account, a server session, or any access to a cluster

## Cloud coverage

AWS and EKS is the documented run, with the full numbers above.

GCP has also been run and tested. Results landed near 82%, in line with AWS, and they were both matched against the expected outcomes and independently verified.

That is one tested run per provider. It is not a repeated-trial detection rate.

---

## Design

Two modes, on purpose.

The landing page is calm: a koi pond, particles, reveals, reduced-motion handling. The console is dense: near-black canvas, liquid-glass cards, a draggable tool dock, the Abyss Core look that exists only on the dashboard.

Type is ArchiType for the wordmark, Manrope for body, IBM Plex Sans Condensed and DM Mono for headings and telemetry.

Motion is a choice. Access is a requirement. A reduced-motion branch is not an accessibility audit, and that audit is still open.

---

## Known limitations

- Frontend is a preview with no connected live cluster
- GCP results come from one tested run and are not yet written up in the case study
- No authenticated public API and no persistent account system
- Ledger outcome labels need refinement
- Accessibility, mobile, legal, asset licensing and production identity reviews are open on the release checklist
- Second-judge support is a design direction, not proof that model agreement fixes false negatives

---

## Production path

The order matters.

1. Secured API and a verified read-only collector
2. Identity and authorization, per-tenant boundaries, rate limiting, monitoring, secret management
3. Provider adapters in read-only mode, each evaluated against recorded benign and hostile windows
4. Response added only after authorization and audit controls are independently reviewed
5. Accessibility and device review, reviewed legal terms, license checks, release review

Secure the service before connecting the service.

---

## Running it

There is no one-command install. Black Pearl is a workflow against a real cluster, and the setup is the hard part.

The quickest way to see it is the [live preview](https://black-pearl-brown.vercel.app/). It shows the recorded EKS incident without touching any cloud account.

To run the full path yourself, this is the order it was run in:

1. Provision the exercise environment with Terraform (the recorded run planned 57 resources and brought up three `t3.micro` workers)
2. Let a baseline period pass with normal activity
3. Introduce the change you want detected, inside a bounded attack window
4. Run Hunter on the attack window, then Analyst on its findings
5. Review the response plan. Responder defaults to dry-run
6. Execute only with the explicit execute mode and a kill switch supplied for that invocation
7. Verify the cluster state directly through the Kubernetes API, not through Responder's own report
8. Run `verify_chain()` against the Chest
9. Preserve evidence, then tear the environment down and query the provider to confirm nothing is left running

Keep collection commands out of the attack window. They show up in the audit log and teach the baseline the wrong thing.

The local snapshot API is optional and read-only. It is for reviewing saved snapshots and ledger history, not for operating a cluster.

---

## Author

Built by Aaroh Seth as the fourth project in a four-part platform story, over a three-month build.

Black Pearl asks what happens when a principal behaves outside its expected authority.

Constrain the claim to the proof.
