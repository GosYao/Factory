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

output "vpc_id" {
  value = data.aws_eks_cluster.lab.vpc_config[0].vpc_id
}
