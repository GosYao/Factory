# One NorthWind environment: its three tables and the IAM identity of each
# workload. Production and staging are two instances of this module, so
# staging is the same shape as production with none of production's data or
# permissions.

locals {
  workloads = {
    workspace       = { namespace = var.namespace, service_account = "workspace" }
    support-agent   = { namespace = var.namespace, service_account = "support-agent" }
    reporting-agent = { namespace = var.namespace, service_account = "reporting-agent" }
  }
  bedrock_statement = {
    Sid      = "InvokeCanadaOnlyModel"
    Effect   = "Allow"
    Action   = ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"]
    Resource = var.bedrock_resources
  }
  policies = {
    workspace = [{
      Sid      = "WorkspaceTable"
      Effect   = "Allow"
      Action   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem", "dynamodb:Query"]
      Resource = [aws_dynamodb_table.workspace.arn]
    }]
    support-agent = [
      {
        Sid      = "ReadActiveOrders"
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:Query"]
        Resource = [aws_dynamodb_table.orders.arn, "${aws_dynamodb_table.orders.arn}/index/*"]
      },
      local.bedrock_statement,
    ]
    reporting-agent = [
      {
        Sid    = "ReadOrdersAndArchive"
        Effect = "Allow"
        Action = ["dynamodb:GetItem", "dynamodb:Query"]
        Resource = [
          aws_dynamodb_table.orders.arn, "${aws_dynamodb_table.orders.arn}/index/*",
          aws_dynamodb_table.archive.arn, "${aws_dynamodb_table.archive.arn}/index/*",
        ]
      },
      local.bedrock_statement,
    ]
  }
}

# ---------------------------------------------------------------- data

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

# One customer-managed key per environment for its tables. The key policy lets
# principals in this account use it only through DynamoDB, so the workload
# roles need no KMS permissions and a role that can read a table still cannot
# use the key for anything else.
resource "aws_kms_key" "tables" {
  description             = "${var.prefix} DynamoDB tables"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AccountAdministers"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "UseThroughDynamoDBOnly"
        Effect    = "Allow"
        Principal = { AWS = "*" }
        Action    = ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:DescribeKey", "kms:CreateGrant"]
        Resource  = "*"
        Condition = {
          StringEquals = {
            "kms:CallerAccount" = data.aws_caller_identity.current.account_id
            "kms:ViaService"    = "dynamodb.${data.aws_region.current.region}.amazonaws.com"
          }
        }
      },
    ]
  })
}

resource "aws_kms_alias" "tables" {
  name          = "alias/${var.prefix}-tables"
  target_key_id = aws_kms_key.tables.key_id
}
resource "aws_dynamodb_table" "orders" {
  name                        = "${var.prefix}-customer-orders"
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "id"
  deletion_protection_enabled = false

  attribute {
    name = "id"
    type = "S"
  }
  attribute {
    name = "type_month"
    type = "S"
  }
  attribute {
    name = "customer_id"
    type = "S"
  }
  attribute {
    name = "open_flag"
    type = "S"
  }
  attribute {
    name = "created_at"
    type = "S"
  }

  global_secondary_index {
    name = "by-type-month"
    key_schema {
      attribute_name = "type_month"
      key_type       = "HASH"
    }
    key_schema {
      attribute_name = "created_at"
      key_type       = "RANGE"
    }
    projection_type = "ALL"
  }
  global_secondary_index {
    name = "by-customer"
    key_schema {
      attribute_name = "customer_id"
      key_type       = "HASH"
    }
    key_schema {
      attribute_name = "created_at"
      key_type       = "RANGE"
    }
    projection_type = "ALL"
  }
  global_secondary_index {
    name = "open-orders"
    key_schema {
      attribute_name = "open_flag"
      key_type       = "HASH"
    }
    key_schema {
      attribute_name = "created_at"
      key_type       = "RANGE"
    }
    projection_type = "ALL"
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.tables.arn
  }
  point_in_time_recovery {
    enabled = true
  }
}

resource "aws_dynamodb_table" "archive" {
  name                        = "${var.prefix}-customer-archive"
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "id"
  deletion_protection_enabled = false

  attribute {
    name = "id"
    type = "S"
  }
  attribute {
    name = "type_month"
    type = "S"
  }
  attribute {
    name = "customer_id"
    type = "S"
  }
  attribute {
    name = "closed_flag"
    type = "S"
  }
  attribute {
    name = "created_at"
    type = "S"
  }
  attribute {
    name = "closed_on"
    type = "S"
  }

  global_secondary_index {
    name = "by-type-month"
    key_schema {
      attribute_name = "type_month"
      key_type       = "HASH"
    }
    key_schema {
      attribute_name = "created_at"
      key_type       = "RANGE"
    }
    projection_type = "ALL"
  }
  global_secondary_index {
    name = "by-customer"
    key_schema {
      attribute_name = "customer_id"
      key_type       = "HASH"
    }
    key_schema {
      attribute_name = "created_at"
      key_type       = "RANGE"
    }
    projection_type = "ALL"
  }
  global_secondary_index {
    name = "closed-accounts"
    key_schema {
      attribute_name = "closed_flag"
      key_type       = "HASH"
    }
    key_schema {
      attribute_name = "closed_on"
      key_type       = "RANGE"
    }
    projection_type = "ALL"
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.tables.arn
  }
  point_in_time_recovery {
    enabled = true
  }
}

resource "aws_dynamodb_table" "workspace" {
  name         = "${var.prefix}-workspace"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "pk"
  range_key    = "sk"

  attribute {
    name = "pk"
    type = "S"
  }
  attribute {
    name = "sk"
    type = "S"
  }
  ttl {
    attribute_name = "ttl"
    enabled        = true
  }
  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.tables.arn
  }
  point_in_time_recovery {
    enabled = true
  }
}

# ---------------------------------------------------------------- workload identities

resource "aws_iam_role" "workload" {
  for_each             = local.workloads
  name                 = "${var.prefix}-${each.key}"
  assume_role_policy   = var.pod_trust_policy
  max_session_duration = 3600
}

resource "aws_iam_role_policy" "workload" {
  for_each = local.workloads
  name     = "least-privilege"
  role     = aws_iam_role.workload[each.key].id
  policy   = jsonencode({ Version = "2012-10-17", Statement = local.policies[each.key] })
}

resource "aws_eks_pod_identity_association" "workload" {
  for_each        = local.workloads
  cluster_name    = var.cluster_name
  namespace       = each.value.namespace
  service_account = each.value.service_account
  role_arn        = aws_iam_role.workload[each.key].arn
}
