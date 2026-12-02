data "aws_caller_identity" "current" {}

data "aws_eks_cluster" "lab" {
  name = var.cluster_name
}

locals {
  account     = data.aws_caller_identity.current.account_id
  model_name  = replace(var.model_id, "/^[a-z]+\\./", "")
  profile_arn = "arn:aws:bedrock:${var.region}:${local.account}:inference-profile/${var.model_id}"
  model_arns  = [for r in var.model_regions : "arn:aws:bedrock:${r}::foundation-model/${local.model_name}"]
}

# ---------------------------------------------------------------- environments

# Production serves factory.toastlabs.io. Staging is the same module in its
# own namespace with its own tables and roles, and no Ingress; the security
# probes and the red-team suite run against it, never against production.
module "production" {
  source            = "./modules/environment"
  prefix            = var.prefix
  namespace         = var.namespace
  cluster_name      = var.cluster_name
  pod_trust_policy  = data.aws_iam_policy_document.pod_trust.json
  bedrock_resources = concat([local.profile_arn], local.model_arns)
}

module "staging" {
  source            = "./modules/environment"
  prefix            = "${var.prefix}-staging"
  namespace         = "${var.namespace}-staging"
  cluster_name      = var.cluster_name
  pod_trust_policy  = data.aws_iam_policy_document.pod_trust.json
  bedrock_resources = concat([local.profile_arn], local.model_arns)
}

moved {
  from = aws_dynamodb_table.orders
  to   = module.production.aws_dynamodb_table.orders
}
moved {
  from = aws_dynamodb_table.archive
  to   = module.production.aws_dynamodb_table.archive
}
moved {
  from = aws_dynamodb_table.workspace
  to   = module.production.aws_dynamodb_table.workspace
}
moved {
  from = aws_iam_role.workload
  to   = module.production.aws_iam_role.workload
}
moved {
  from = aws_iam_role_policy.workload
  to   = module.production.aws_iam_role_policy.workload
}
moved {
  from = aws_eks_pod_identity_association.workload
  to   = module.production.aws_eks_pod_identity_association.workload
}
# ---------------------------------------------------------------- image registry

resource "aws_ecr_repository" "app" {
  name                 = "${var.prefix}/agent-workspace"
  image_tag_mutability = "IMMUTABLE"
  image_scanning_configuration {
    scan_on_push = true
  }
  encryption_configuration {
    encryption_type = "AES256"
  }
}

resource "aws_ecr_lifecycle_policy" "app" {
  repository = aws_ecr_repository.app.name
  policy = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "Keep the 20 most recent images"
      selection    = { tagStatus = "any", countType = "imageCountMoreThan", countNumber = 20 }
      action       = { type = "expire" }
    }]
  })
}

# ---------------------------------------------------------------- workload trust

data "aws_iam_policy_document" "pod_trust" {
  statement {
    actions = ["sts:AssumeRole", "sts:TagSession"]
    principals {
      type        = "Service"
      identifiers = ["pods.eks.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account]
    }
    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = [data.aws_eks_cluster.lab.arn]
    }
  }
}

# ---------------------------------------------------------------- TLS certificate

# DNS for the domain is not in Route 53, so the validation CNAME from the
# certificate_validation output must be added at the DNS provider.
resource "aws_acm_certificate" "workspace" {
  domain_name       = var.domain_name
  validation_method = "DNS"
  key_algorithm     = "EC_prime256v1"
  lifecycle {
    create_before_destroy = true
  }
}

# ---------------------------------------------------------------- web application firewall

# Attached to the workspace ALB through the Ingress annotation
# alb.ingress.kubernetes.io/wafv2-acl-arn.
resource "aws_wafv2_web_acl" "workspace" {
  name  = "${var.prefix}-workspace"
  scope = "REGIONAL"

  default_action {
    allow {}
  }

  rule {
    name     = "rate-limit-per-ip"
    priority = 0
    action {
      block {}
    }
    statement {
      rate_based_statement {
        limit                 = var.waf_requests_per_5min
        evaluation_window_sec = 300
        aggregate_key_type    = "IP"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "rate-limit-per-ip"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "rate-limit-api-writes-per-ip"
    priority = 1
    action {
      block {}
    }
    statement {
      rate_based_statement {
        limit                 = var.waf_api_writes_per_5min
        evaluation_window_sec = 300
        aggregate_key_type    = "IP"
        scope_down_statement {
          and_statement {
            statement {
              byte_match_statement {
                search_string         = "POST"
                positional_constraint = "EXACTLY"
                field_to_match {
                  method {}
                }
                text_transformation {
                  priority = 0
                  type     = "NONE"
                }
              }
            }
            statement {
              byte_match_statement {
                search_string         = "/api/"
                positional_constraint = "STARTS_WITH"
                field_to_match {
                  uri_path {}
                }
                text_transformation {
                  priority = 0
                  type     = "NONE"
                }
              }
            }
          }
        }
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "rate-limit-api-writes-per-ip"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "aws-ip-reputation"
    priority = 2
    override_action {
      none {}
    }
    statement {
      managed_rule_group_statement {
        vendor_name = "AWS"
        name        = "AWSManagedRulesAmazonIpReputationList"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "aws-ip-reputation"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "aws-common"
    priority = 3
    override_action {
      none {}
    }
    statement {
      managed_rule_group_statement {
        vendor_name = "AWS"
        name        = "AWSManagedRulesCommonRuleSet"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "aws-common"
      sampled_requests_enabled   = true
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "${var.prefix}-workspace"
    sampled_requests_enabled   = true
  }
}
# ---------------------------------------------------------------- AWS Load Balancer Controller

resource "aws_iam_role" "lbc" {
  name               = "${var.prefix}-aws-load-balancer-controller"
  assume_role_policy = data.aws_iam_policy_document.pod_trust.json
}

resource "aws_iam_policy" "lbc" {
  name        = "${var.prefix}-AWSLoadBalancerControllerIAMPolicy"
  description = "Upstream policy for aws-load-balancer-controller v3.7.0"
  policy      = file("${path.module}/lbc-iam-policy.json")
}

resource "aws_iam_role_policy_attachment" "lbc" {
  role       = aws_iam_role.lbc.name
  policy_arn = aws_iam_policy.lbc.arn
}

resource "aws_eks_pod_identity_association" "lbc" {
  cluster_name    = var.cluster_name
  namespace       = "kube-system"
  service_account = "aws-load-balancer-controller"
  role_arn        = aws_iam_role.lbc.arn
}
