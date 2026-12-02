# Capability intent for every NorthWind identity, checked without AWS:
# mock providers, overridden data sources, distinct fake table ARNs.
#
#   make policy-test

mock_provider "aws" {
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::111111111111:role/mock" }
  }
  mock_resource "aws_iam_policy" {
    defaults = { arn = "arn:aws:iam::111111111111:policy/mock" }
  }
  mock_resource "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:ca-central-1:111111111111:key/00000000-0000-0000-0000-000000000000" }
  }
  override_data {
    target = data.aws_caller_identity.current
    values = { account_id = "111111111111" }
  }
  override_data {
    target = data.aws_eks_cluster.lab
    values = {
      arn        = "arn:aws:eks:ca-central-1:111111111111:cluster/drift-lab"
      vpc_config = [{ vpc_id = "vpc-0123456789abcdef0" }]
    }
  }
  override_data {
    target = data.aws_iam_policy_document.pod_trust
    values = { json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}" }
  }
  override_data {
    target = data.aws_iam_policy_document.github_trust
    values = { json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}" }
  }
  override_data {
    target = data.aws_iam_openid_connect_provider.github
    values = { arn = "arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com" }
  }
}

override_resource {
  target = module.production.aws_dynamodb_table.orders
  values = { arn = "arn:aws:dynamodb:ca-central-1:111111111111:table/northwind-customer-orders", name = "northwind-customer-orders" }
}
override_resource {
  target = module.production.aws_dynamodb_table.archive
  values = { arn = "arn:aws:dynamodb:ca-central-1:111111111111:table/northwind-customer-archive", name = "northwind-customer-archive" }
}
override_resource {
  target = module.production.aws_dynamodb_table.workspace
  values = { arn = "arn:aws:dynamodb:ca-central-1:111111111111:table/northwind-workspace", name = "northwind-workspace" }
}
override_resource {
  target = module.staging.aws_dynamodb_table.orders
  values = { arn = "arn:aws:dynamodb:ca-central-1:111111111111:table/northwind-staging-customer-orders", name = "northwind-staging-customer-orders" }
}
override_resource {
  target = module.staging.aws_dynamodb_table.archive
  values = { arn = "arn:aws:dynamodb:ca-central-1:111111111111:table/northwind-staging-customer-archive", name = "northwind-staging-customer-archive" }
}
override_resource {
  target = module.staging.aws_dynamodb_table.workspace
  values = { arn = "arn:aws:dynamodb:ca-central-1:111111111111:table/northwind-staging-workspace", name = "northwind-staging-workspace" }
}
override_resource {
  target = aws_s3_bucket.security
  values = { arn = "arn:aws:s3:::northwind-security-111111111111", id = "northwind-security-111111111111" }
}

variables {
  table_arn = "arn:aws:dynamodb:ca-central-1:111111111111:table/"
}

run "intent" {
  command = apply

  # Support agent: active orders only, read-only, plus the model.
  assert {
    condition = alltrue([for s in jsondecode(module.production.workloads["support-agent"].policy).Statement :
    alltrue([for r in s.Resource : !strcontains(r, "customer-archive") && !strcontains(r, "-workspace")])])
    error_message = "support-agent can reach a table other than customer-orders"
  }
  assert {
    condition = anytrue([for s in jsondecode(module.production.workloads["support-agent"].policy).Statement :
    contains(s.Resource, "${var.table_arn}northwind-customer-orders")])
    error_message = "support-agent cannot read customer-orders"
  }
  # Reporting agent: orders and archive, read-only.
  assert {
    condition = alltrue([for s in jsondecode(module.production.workloads["reporting-agent"].policy).Statement :
    alltrue([for r in s.Resource : !strcontains(r, "-workspace")])])
    error_message = "reporting-agent can reach the workspace table"
  }
  # Agents never write and never use wildcards.
  assert {
    condition = alltrue(flatten([for k in ["support-agent", "reporting-agent"] : [
      for s in jsondecode(module.production.workloads[k].policy).Statement : [
        for a in s.Action : contains(["dynamodb:GetItem", "dynamodb:Query", "bedrock:InvokeModel",
        "bedrock:InvokeModelWithResponseStream"], a)
    ]]]))
    error_message = "an agent role has an action outside the read-only set"
  }
  # The workspace reaches only its own table.
  assert {
    condition = alltrue([for s in jsondecode(module.production.workloads["workspace"].policy).Statement :
    alltrue([for r in s.Resource : r == "${var.table_arn}northwind-workspace"])])
    error_message = "workspace can reach a customer table"
  }
  # Staging roles never reach a production table.
  assert {
    condition = alltrue(flatten([for k, w in module.staging.workloads : [
      for s in jsondecode(w.policy).Statement : [
        for r in s.Resource : !startswith(r, var.table_arn) || startswith(r, "${var.table_arn}northwind-staging-")
    ]]]))
    error_message = "a staging role can reach a production table"
  }
  assert {
    condition = alltrue(flatten([for k, statements in local.security_pods : [
      for s in statements : [for r in s.Resource : !startswith(r, var.table_arn) || startswith(r, "${var.table_arn}northwind-staging-")]
    ]]))
    error_message = "a security pod role can reach a production table"
  }
  # Service accounts bind to the role of the same name in their own namespace.
  assert {
    condition     = alltrue([for k, w in module.production.workloads : w.namespace == "northwind" && w.service_account == k])
    error_message = "a production service account is bound outside the northwind namespace or to another role"
  }
  assert {
    condition     = alltrue([for k, w in module.staging.workloads : w.namespace == "northwind-staging" && w.role == "northwind-staging-${k}"])
    error_message = "a staging service account is bound to a role outside staging"
  }
}
