variable "region" {
  description = "AWS region — must match the trilogy's home waters"
  type        = string
  default     = "ap-south-1"
}

variable "cluster_name" {
  description = "EKS cluster name"
  type        = string
  default     = "black-pearl"
}

variable "cluster_version" {
  description = "Kubernetes version for EKS"
  type        = string
  default     = "1.33"
}

variable "node_instance_type" {
  description = "Node size — the rum ration allows a bit more muscle"
  type        = string
  default     = "t3.micro"
}
