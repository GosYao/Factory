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

variable "domain_name" {
  type        = string
  description = "Public name for the workspace. DNS is hosted outside Route 53, so validation records are added by hand."
  default     = "factory.toastlabs.io"
}

variable "waf_requests_per_5min" {
  type        = number
  description = "Requests one IP address may make in 5 minutes before WAF blocks it."
  default     = 600
}

variable "waf_api_writes_per_5min" {
  type        = number
  description = "POST requests to /api/ one IP address may make in 5 minutes."
  default     = 60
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

variable "github_repository" {
  type        = string
  description = "owner/name of the repository whose security-nightly jobs may read security results."
  default     = "GosYao/Factory"
}

variable "github_repository_with_ids" {
  type        = string
  description = "The same repository in GitHub's immutable-id subject format, owner@id/name@id."
  default     = "GosYao@45461592/Factory@1480013439"
}
