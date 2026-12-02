variable "region" {
  type    = string
  default = "ca-central-1"
}

variable "cluster_name" {
  type    = string
  default = "drift-lab"
}

variable "namespace" {
  type    = string
  default = "northwind"
}

variable "prefix" {
  type    = string
  default = "northwind"
}

variable "model_id" {
  type        = string
  description = "Bedrock inference profile. The ca. profiles route only to ca-central-1 and ca-west-1."
  default     = "ca.anthropic.claude-sonnet-5-5"
}

variable "model_regions" {
  type        = list(string)
  description = "Regions the Canada inference profile may route to."
  default     = ["ca-central-1", "ca-west-1"]
}
