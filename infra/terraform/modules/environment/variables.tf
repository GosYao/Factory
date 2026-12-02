variable "prefix" {
  type        = string
  description = "Name prefix for this environment's tables and roles."
}

variable "namespace" {
  type        = string
  description = "Kubernetes namespace whose service accounts get this environment's roles."
}

variable "cluster_name" {
  type = string
}

variable "pod_trust_policy" {
  type        = string
  description = "Trust policy for EKS Pod Identity roles."
}

variable "bedrock_resources" {
  type        = list(string)
  description = "Inference profile and foundation model ARNs the agents may invoke."
}
