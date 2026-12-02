output "tables" {
  value = {
    orders    = { name = aws_dynamodb_table.orders.name, arn = aws_dynamodb_table.orders.arn }
    archive   = { name = aws_dynamodb_table.archive.name, arn = aws_dynamodb_table.archive.arn }
    workspace = { name = aws_dynamodb_table.workspace.name, arn = aws_dynamodb_table.workspace.arn }
  }
}

output "workloads" {
  description = "Service account to role binding, and the policy each role holds."
  value = { for k, w in local.workloads : k => {
    namespace       = w.namespace
    service_account = w.service_account
    role            = aws_iam_role.workload[k].name
    policy          = aws_iam_role_policy.workload[k].policy
  } }
}
