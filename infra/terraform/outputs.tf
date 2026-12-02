output "ecr_repository_url" {
  value = aws_ecr_repository.app.repository_url
}

output "tables" {
  value = {
    orders    = aws_dynamodb_table.orders.name
    archive   = aws_dynamodb_table.archive.name
    workspace = aws_dynamodb_table.workspace.name
  }
}

output "workload_roles" {
  value = { for k, r in aws_iam_role.workload : k => r.name }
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
