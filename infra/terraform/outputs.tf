output "ecr_repository_url" {
  value = aws_ecr_repository.app.repository_url
}

output "tables" {
  value = { for k, t in module.production.tables : k => t.name }
}

output "workload_roles" {
  value = { for k, w in module.production.workloads : k => w.role }
}

output "staging_tables" {
  value = { for k, t in module.staging.tables : k => t.name }
}

output "staging_workload_roles" {
  value = { for k, w in module.staging.workloads : k => w.role }
}

output "certificate_arn" {
  value = aws_acm_certificate.workspace.arn
}

output "certificate_validation" {
  description = "CNAME to add at the DNS provider so ACM can issue the certificate"
  value = [for o in aws_acm_certificate.workspace.domain_validation_options : {
    name  = o.resource_record_name
    type  = o.resource_record_type
    value = o.resource_record_value
  }]
}

output "waf_web_acl_arn" {
  value = aws_wafv2_web_acl.workspace.arn
}

output "vpc_id" {
  value = data.aws_eks_cluster.lab.vpc_config[0].vpc_id
}

output "security_bucket" {
  value = aws_s3_bucket.security.bucket
}

output "github_security_read_role_arn" {
  value = aws_iam_role.github_security_read.arn
}
