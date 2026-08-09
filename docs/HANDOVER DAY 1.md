# Black Pearl — Day 1 Handover

Chapter IV of the Platform Trilogy. Author: kaaaaash. Date: 2026-08-08.

Day 1 covered the Foundation: provisioning the cluster and getting runtime detection working. The infrastructure half is complete and verified. The Hunter, which consumes the audit log, has not been started.

## What was built

Terraform in `infra/` now provisions:

- VPC, `10.0.0.0/16`, two availability zones, public and private subnets, single NAT gateway
- EKS cluster `black-pearl`, Kubernetes 1.33
- Managed node group `kraken`, 3 x t3.micro on Amazon Linux 2023
- Control plane audit logging to CloudWatch

Files: `versions.tf`, `variables.tf`, `vpc.tf`, `eks.tf`, `outputs.tf`. The plan was 54 resources, applied across two passes for the reason described below.

## Cluster

| Item | Value |
| --- | --- |
| Name | black-pearl |
| Endpoint | [https://9062E4A3A4425CBC5171578D5D5C4993.gr7.ap-south-1.eks.amazonaws.com](https://9062E4A3A4425CBC5171578D5D5C4993.gr7.ap-south-1.eks.amazonaws.com) |
| Version | v1.33.13-eks-254016e |
| Nodes | 3 x t3.micro, Amazon Linux 2023.12, kernel 6.12 |
| Region | ap-south-1 |

## The Free Tier blocker

The first apply failed. The node group sat in `CREATING` for 23 minutes with the Auto Scaling Group reporting desired 2 and actual 0, and no EC2 instances in any state, not even terminated.

The cause came from the ASG scaling activity log:

```
InvalidParameterCombination - The specified instance type is not eligible for Free Tier.
```

The account is on the AWS Free Plan, which restricts which instance types can be launched. `t3.large` is not permitted. The on-demand vCPU quota was 16, so quota was never the constraint.

Resolution: switched `node_instance_type` to `t3.micro` and raised the node count from 2 to 3 to partly compensate for the smaller instances. The second apply added only the node group and took about 8 minutes, because the VPC and control plane were already standing.

Two things worth remembering from this:

- `health: []` on `describe-nodegroup` does not mean healthy. It means no issues have been recorded yet. A node group can sit in `CREATING` for a long time while silently failing.
- `aws autoscaling describe-scaling-activities` is where launch failures actually surface. That should be the first place to look, not the last.

## Audit logging

`cluster_enabled_log_types` is set to `audit`, `api` and `authenticator`, with 7 day retention. Log group `/aws/eks/black-pearl/cluster` contains the stream:

```
kube-apiserver-audit-3abfb47337e5de93a2e20c97fa69837e
```

This is the Hunter's primary data source. Nothing consumes it yet.

## Falco

Installed with Helm rather than Terraform. That is a deliberate choice for now, since the chart values are still being tuned; it can move into Terraform later once settled.

```bash
helm install falco falcosecurity/falco \
  --namespace falco --create-namespace \
  --set driver.kind=modern_ebpf \
  --set falcosidekick.enabled=false \
  --set resources.requests.cpu=100m \
  --set resources.requests.memory=128Mi \
  --set resources.limits.memory=512Mi
```

`modern_ebpf` was chosen over the kernel module driver for two reasons: the nodes run kernel 6.12, which supports it natively, and compiling a kernel module at boot on a 1 vCPU node is both slow and fragile.

Verified end to end. Reading `/etc/shadow` inside a throwaway alpine pod produced:

```
Warning Sensitive file opened for reading by non-trusted program |
file=/etc/shadow evt_type=open user=root process=cat
proc_exepath=/bin/busybox command=cat /etc/shadow
container_name=falco-test container_image_repository=docker.io/library/alpine
k8s_pod_name=falco-test k8s_ns_name=default
```

That enrichment (file, process, container, image, pod, namespace) is the context the Analyst will need later to reason about an incident. All three DaemonSet pods are `Running` with zero restarts.

## Constraints and tradeoffs

t3.micro allows 4 pods per node, so 12 cluster wide, with only about 512Mi allocatable memory per node.

At 11 pods (3 aws-node, 3 kube-proxy, 2 coredns, 3 falco) the cluster was effectively full. Both CoreDNS replicas had landed on the same node, filling it, so the third Falco pod would not schedule and one node was left unmonitored. For a security sensor that is a real gap, not a cosmetic one.

CoreDNS was scaled to a single replica to free a slot, which let Falco schedule on all three nodes.

That is a stopgap. It removes DNS redundancy, which is acceptable on a throwaway build cluster and would not be acceptable anywhere real. Two follow-ups come out of it:

- Enable VPC CNI prefix delegation to raise t3.micro from 4 to roughly 17 pods per node.
- Restore CoreDNS to 2 replicas once that headroom exists.

Also note that Falco's 512Mi limit is the entire allocatable memory of a node. No OOM kills have occurred, but restart counts are worth watching.

## Cost

The nodes are Free Tier and cost nothing. The control plane (about $2.40/day) and the NAT gateway (about $1.10/day) are not free and bill against account credits, so the cluster costs roughly $3.50/day while it is standing.

`scripts/destroy.sh` must be run at the end of every session.

## Outstanding

Day 2 opens with:

1. VPC CNI prefix delegation, then CoreDNS back to 2 replicas.
2. The Hunter: consume the `kube-apiserver-audit` stream and establish a behavioural baseline.
3. Still pending from Day 0 and needing a browser: Slack webhook, Nemotron key, Postgres connection string. None of them blocked Day 1.