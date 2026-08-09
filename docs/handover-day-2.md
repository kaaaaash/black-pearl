# Black Pearl — Day 2 Handover

Day 2 rebuilt the cluster properly, fixed the commit history, and shipped the first piece of the Kraken. The pod density ceiling that forced a workaround on Day 1 is gone, and the Hunter is reading the audit log and producing a baseline.

## What was built

The cluster was torn down at the end of Day 1, so Day 2 started from nothing. Before rebuilding, both sides of the teardown were checked: `terraform state list | wc -l` returned 0 and `aws eks list-clusters` returned an empty array. Terraform state alone is not proof, since state can drift from reality. Two independent confirmations were needed.

All five Terraform files from Day 1 turned out to be untracked in Git. They were committed before any new work started. `infra/.terraform.lock.hcl` was included deliberately: it pins provider versions and their hashes, so leaving it out invites a future `terraform init` to silently pull a different provider version.

## Pod density: the actual fix

Day 1 ended with a workaround. Falco needed three pods, the nodes only had room for two, and CoreDNS was scaled from 2 replicas to 1 to free a slot. That was recorded at the time as a stopgap, not a fix.

The real constraint is that t3.micro instances allow only 4 pods each by default, because the pod limit is derived from how many IP addresses the instance type can carry. Two changes in `infra/eks.tf` lifted it:

```hcl
cluster_addons = {
  vpc-cni = {
    before_compute = true
    most_recent    = true
    configuration_values = jsonencode({
      env = {
        ENABLE_PREFIX_DELEGATION = "true"
        WARM_PREFIX_TARGET       = "1"
      }
    })
  }
}
```

Prefix delegation makes the CNI assign each node a /28 prefix (16 addresses) instead of individual IPs. `before_compute = true` matters: the addon has to be configured before nodes join, or they register with the old limit and keep it.

The kubelet also has to be told about the new ceiling, via `cloudinit_pre_nodeadm` on the node group:

```yaml
apiVersion: node.eks.aws/v1alpha1
kind: NodeConfig
spec:
  kubelet:
    config:
      maxPods: 17
```

Results, confirmed from the nodes themselves and from the AWS side:

|                    | Day 1 | Day 2 |
| ------------------ | ----- | ----- |
| Pods per node      | 4     | 17    |
| Cluster capacity   | 12    | 51    |
| System pods in use | 8     | 8     |
| Free slots         | 1     | 43    |

CoreDNS came back at 2 replicas on its own. The Day 1 patch was never reapplied and was never needed, which is the clearest possible demonstration of the difference between patching a symptom and removing a cause.

Memory is now the binding constraint instead of pod count. Each node reports roughly 524976Ki allocatable, about 1.5Gi across the cluster. Pod slots are no longer what runs out first.

## Cluster

| Item          | Value                                                                  |
| ------------- | ---------------------------------------------------------------------- |
| Name          | black-pearl                                                            |
| Kubernetes    | 1.33                                                                   |
| Region        | ap-south-1                                                             |
| Endpoint      | https://AD0533262030B2D87E7E83E169D21AC5.gr7.ap-south-1.eks.amazonaws.com |
| Nodes         | ip-10-0-1-17, ip-10-0-1-240, ip-10-0-2-121                             |
| Instance type | t3.micro x 3                                                           |
| vpc-cni addon | v1.23.0-eksbuild.1, ACTIVE, prefix delegation on                       |

`terraform plan` reported 57 to add, 0 to change, 0 to destroy. The apply took about 18 minutes and added all 57.

## Git authorship rewrite

A commit was noticed carrying the wrong author. The cause was the global `~/.gitconfig`, which set `aarohseth <aarohseth01@gmail.com>`. All five commits in the repository were affected.

Git keeps two separate identities: the author baked into each commit at the time it is made, and the credentials used to push. Fixing the second does nothing to the first. GitHub attributes commits by email address, not by name, so the email is the field that matters.

The rewrite was done in this order:

1. `git branch -f backup-before-rewrite` to preserve the original history locally.
2. Repository-local `user.name` and `user.email` set to `kaaaaash` and `scaptaink@gmail.com`. Local rather than global, so other projects on the machine are untouched.
3. `git filter-branch -f --env-filter` over `main` only, not `--all`. Scoping to one branch is what allows the backup branch to keep the original identities.
4. `git push --force-with-lease origin main`.

`--force-with-lease` was used rather than `--force`. It refuses the push if the remote has moved since it was last fetched, which removes the one way this operation can destroy someone else's work.

All five commits now read `kaaaaash <scaptaink@gmail.com>`, confirmed by reading back from `origin/main` rather than trusting the local view.

## Falco reinstall

Falco is installed with Helm rather than Terraform, which is a deliberate choice, but it means Falco does not survive a teardown and has to be reinstalled every session.

The first attempt failed:

```
Error: INSTALLATION FAILED: Get "https://release-assets.githubusercontent.com/...falco-9.1.0.tgz...": context deadline exceeded (Client.Timeout exceeded while awaiting headers)
```

This was a slow internet connection, not a cluster problem. Helm never reached Kubernetes; it stalled downloading the chart from GitHub's release asset CDN.

Worth recording: `--timeout 6m` does not apply to the download. That flag controls how long Helm waits for Kubernetes resources to become ready. The HTTP fetch has its own shorter timeout that cannot be raised from the command line.

The fix was to separate fetching the chart from installing it:

```bash
helm pull falcosecurity/falco --destination /tmp

helm install falco /tmp/falco-9.1.0.tgz --namespace falco --create-namespace \
  --set driver.kind=modern_ebpf \
  --set falcosidekick.enabled=false \
  --set resources.requests.cpu=100m \
  --set resources.requests.memory=128Mi \
  --set resources.limits.memory=512Mi \
  --wait --timeout 6m
```

Retrying a 177KB download is cheap and has no effect on the cluster. When one command both fetches and installs, a failure gives no indication of which half broke.

All three Falco pods are Running with 2/2 containers ready and zero restarts, one per node. No CoreDNS adjustment was required this time.

## The Hunter

The first head of the Kraken, and the first application code in the project. It lives in `kraken/hunter/baseline.py` and reads the kube-apiserver audit stream out of CloudWatch to describe normal control plane activity: which principals talk to the cluster, what they do, to which resources, and how often.

It does not detect anything yet. Anomaly scoring is meaningless without a trustworthy description of normal to compare against.

Three decisions shaped it:

**Streams are discovered by prefix, never hardcoded.** The audit stream name ends in a hash tied to the cluster instance and changes on every rebuild. A hardcoded name fails silently, and "no new events" is indistinguishable from "a quiet cluster".

**Only `ResponseComplete` events are counted.** The API server emits an event at several stages of each request. Counting every stage inflates all totals by an inconsistent multiplier, which makes comparing two time windows useless.

**Infrastructure principals are separated from the rest.** Names beginning `system:` or `eks:` are the cluster's own controllers and account for over 99% of traffic. Pooled with real users, a human doing something unusual becomes a rounding error.

The Hunter runs locally against the CloudWatch API rather than inside the cluster. It needs no Dockerfile, no registry, and none of the scarce node memory, and the edit-and-rerun loop is seconds instead of minutes. Containerising unproven code means debugging Kubernetes and Python at the same time.

## What the first baseline shows

A 180 minute window covering the cluster's entire life: 46787 events read, 43485 counted, 46 distinct principals.

| Verb             | Count |
| ---------------- | ----- |
| get              | 25771 |
| update           | 12155 |
| watch            | 2746  |
| list             | 1675  |
| create           | 620   |
| patch            | 501   |
| delete           | 14    |
| deletecollection | 3     |

`coordination.k8s.io/leases` alone accounts for 22581 events, over half of all traffic. That is leader election heartbeats. Any future detection work will need to model leases separately or they will swamp every statistic.

Only three principals are not infrastructure:

| Principal                                                      | Count | Tooling                |
| -------------------------------------------------------------- | ----- | ---------------------- |
| assumed-role/AWSServiceRoleForAmazonEKS/eks-event-service       | 196   | eks-event-service      |
| user/black-pearl-builder                                       | 37    | Helm, kubectl          |
| assumed-role/AWSServiceRoleForAmazonEKS/EKSClusterInsightsAuth  | 4     | Kubernetes Java Client |

Human activity is around 0.1% of cluster traffic. That is precisely why unusual human activity is findable.

The busiest single principal is `system:anonymous` at 6620 events. Those are unauthenticated health checks against `/healthz`, `/readyz` and `/livez` from the load balancer and kubelets. Legitimate, but worth knowing that the top talker on the cluster needs no credentials.

### Background failure rates

The most useful finding. Response codes on a cluster three hours old, with nobody attacking it:

| Code | Count |
| ---- | ----- |
| 200  | 41271 |
| 404  | 1142  |
| 201  | 679   |
| 403  | 287   |
| 500  | 74    |
| 422  | 15    |
| 409  | 12    |
| 429  | 3     |
| 304  | 2     |

A detector that alerted on permission denied would have fired 287 times today, every one a false positive. Components probe for optional APIs, find them missing, and move on. There is a constant background rate of failure in a healthy cluster, and detection has to compare against that rate rather than against zero.

The collector was run twice, 30 minutes apart, which turned the snapshot into a rate:

|                  | 150 min | 180 min | Change |
| ---------------- | ------- | ------- | ------ |
| 500              | 74      | 74      | none   |
| delete           | 14      | 14      | none   |
| deletecollection | 3       | 3       | none   |
| 403              | 248     | 287     | +39    |
| 404              | 1012    | 1142    | +130   |

The server errors are frozen, so every 500 happened during cluster bootstrap and none are ongoing. Nothing is being deleted. The failures that are still growing run at roughly 1.3 denials and 4.3 not-founds per minute. A threshold of "any 403" would fire around 1900 times a day; "ten 403s from one principal within a minute" is defensible, and there is now evidence for why.

None of this is knowable from a single snapshot.

## Mistakes worth recording

**A missing `import` keyword.** The first version of `baseline.py` contained `from botocore.exceptions ClientError, NoCredentialsError`, which is a syntax error. Caught on the first run. The remaining logic was then tested against synthetic audit events before rerunning, covering stage filtering, subresource key formatting, and malformed records.

**A silent pip failure.** `pip install --quiet boto3` was run during the same connectivity problem that killed the Helm download. It failed, `--quiet` hid the reason, the output was never checked, and it resurfaced later as a confusing `ModuleNotFoundError`. Two separate problems today traced back to the same bad connection, both arriving disguised as something else. Verification steps at the end of each batch exist for this.

**A blind spot in the collector.** The first baseline binned 8455 events, 22% of all traffic, as `unknown`. Those were requests to endpoints like `/healthz`, `/version` and `/openapi/v2`, which carry no `objectRef` because they do not target a Kubernetes object. Falling back to the request URI dropped `unknown` to 0. Discovery endpoints are what reconnaissance tooling reads first, so leaving them uncategorised would have been a real gap.

## Cost

Roughly $3.50 per day while running: about $2.40 for the EKS control plane and about $1.10 for the NAT gateway. The three t3.micro nodes are free tier. "Free tier" covers the nodes only, not the control plane.

The nightly teardown remains the main cost control:

```bash
cd ~/black-pearl && ./scripts/destroy.sh
```

Budget `black-pearl-monthly` is set at $90 with alerts at 50% and 80%, status HEALTHY. Day 2 spend was about $0.20.

## Outstanding

Carried from Day 0 and still needing a browser: Slack webhook URL, NVIDIA NIM API key, and a Postgres connection string for the Dead Man's Chest. None of them blocked Day 2.

Other open items:

- Add a LICENSE file.
- Tighten `black-pearl-builder` from AdministratorAccess to least privilege.
- Delete `backup-before-rewrite` and `refs/original/refs/heads/main` once GitHub attribution is confirmed by eye. Both are local only and cost nothing to keep.
- Remove the remaining emoji from the output of `scripts/destroy.sh`.
- Consider moving Falco into Terraform once the chart values settle, so it survives teardown.
- Optional: drop the NAT gateway to save about $1.10 per day by placing nodes in public subnets.
- Trilogy salvage checks from the PRD assume Prometheus, Grafana and Argo Rollouts are present. Nothing is installed on this cluster, so those checks need rescoping or the components need installing.

## Where Day 3 starts

The Hunter describes normal. The next step is teaching it to notice when something is not normal, which means deciding what "not normal" means in terms of the rates measured above rather than in the abstract.
