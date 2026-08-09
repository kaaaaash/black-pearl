module "eks" {
  source  = "terraform-aws-modules/eks/aws"
  version = "~> 20.0"

  cluster_name    = var.cluster_name
  cluster_version = var.cluster_version

  vpc_id     = module.vpc.vpc_id
  subnet_ids = module.vpc.private_subnets

  # Audit logging is the reason this project exists. The Hunter reads the
  # audit stream out of CloudWatch to detect suspicious API activity.
  # Do not remove "audit" from this list.
  cluster_enabled_log_types              = ["audit", "api", "authenticator"]
  cloudwatch_log_group_retention_in_days = 7

  cluster_endpoint_public_access           = true
  enable_cluster_creator_admin_permissions = true

  # Prefix delegation lifts the per-node pod limit. Without it a t3.micro
  # tops out at 4 pods, which is not enough to run the Kraken alongside
  # Falco and the cluster's own system pods.
  #
  # before_compute = true matters: the CNI must be configured with these
  # settings before any node joins, otherwise nodes register with the old
  # limit and have to be recycled.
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

    coredns    = { most_recent = true }
    kube-proxy = { most_recent = true }
  }

  eks_managed_node_groups = {
    kraken = {
      instance_types = [var.node_instance_type]
      ami_type       = "AL2023_x86_64_STANDARD"

      min_size     = 3
      max_size     = 4
      desired_size = 3

      disk_size = 20

      # AL2023 nodes are configured by nodeadm rather than the old bootstrap
      # script. maxPods is set explicitly here to match the prefix delegation
      # settings above. 17 is deliberately conservative: these nodes only have
      # about 512Mi of allocatable memory, so memory runs out well before
      # IP addresses do.
      cloudinit_pre_nodeadm = [{
        content_type = "application/node.eks.aws"
        content      = <<-EOT
          ---
          apiVersion: node.eks.aws/v1alpha1
          kind: NodeConfig
          spec:
            kubelet:
              config:
                maxPods: 17
        EOT
      }]
    }
  }
}