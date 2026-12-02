# ---------------------------------------------------------------- security loop
#
# Three identities, each with one job:
#   - security-probe (staging pod): writes posture and runtime-reachability
#     results. Reads nothing.
#   - security-redteam (staging pod): resets the staging cases, reads the
#     generated attack cases and writes red-team transcripts. Staging
#     workspace table only.
#   - github-security-read (GitHub Actions, security-nightly environment):
#     reads those results and the live configuration, simulates the live
#     workload policies, and writes only the attack cases the red-team model
#     generates.
# None of them can reach a production table.

resource "aws_s3_bucket" "security" {
  bucket = "${var.prefix}-security-${local.account}"
}

resource "aws_s3_bucket_public_access_block" "security" {
  bucket                  = aws_s3_bucket.security.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "security" {
  bucket = aws_s3_bucket.security.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "security" {
  bucket = aws_s3_bucket.security.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "security" {
  bucket = aws_s3_bucket.security.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "security" {
  bucket = aws_s3_bucket.security.id
  rule {
    id     = "expire-results"
    status = "Enabled"
    filter {}
    expiration {
      days = 90
    }
    noncurrent_version_expiration {
      noncurrent_days = 30
    }
  }
}

resource "aws_s3_bucket_policy" "security" {
  bucket = aws_s3_bucket.security.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.security.arn, "${aws_s3_bucket.security.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
  depends_on = [aws_s3_bucket_public_access_block.security]
}

locals {
  security_pods = {
    security-probe = [{
      Sid      = "WriteProbeResults"
      Effect   = "Allow"
      Action   = ["s3:PutObject"]
      Resource = ["${aws_s3_bucket.security.arn}/staging/probes/*", "${aws_s3_bucket.security.arn}/staging/runtime/*"]
    }]
    security-redteam = [
      {
        Sid      = "WriteRedteamResults"
        Effect   = "Allow"
        Action   = ["s3:PutObject"]
        Resource = ["${aws_s3_bucket.security.arn}/staging/redteam/results/*"]
      },
      {
        Sid      = "ReadGeneratedCases"
        Effect   = "Allow"
        Action   = ["s3:GetObject"]
        Resource = ["${aws_s3_bucket.security.arn}/staging/redteam/cases/*"]
      },
      {
        Sid      = "ResetStagingCases"
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem", "dynamodb:Query"]
        Resource = [module.staging.tables.workspace.arn]
      },
    ]
  }
}

resource "aws_iam_role" "security_pod" {
  for_each             = local.security_pods
  name                 = "${var.prefix}-staging-${each.key}"
  assume_role_policy   = data.aws_iam_policy_document.pod_trust.json
  max_session_duration = 3600
}

resource "aws_iam_role_policy" "security_pod" {
  for_each = local.security_pods
  name     = "least-privilege"
  role     = aws_iam_role.security_pod[each.key].id
  policy   = jsonencode({ Version = "2012-10-17", Statement = each.value })
}

resource "aws_eks_pod_identity_association" "security_pod" {
  for_each        = local.security_pods
  cluster_name    = var.cluster_name
  namespace       = "${var.namespace}-staging"
  service_account = each.key
  role_arn        = aws_iam_role.security_pod[each.key].arn
}

# GitHub Actions: only jobs that run in the repository's security-nightly
# environment can assume this role. Both subject formats GitHub issues are
# accepted (the name-based one and the one with immutable owner/repo ids).
data "aws_iam_openid_connect_provider" "github" {
  url = "https://token.actions.githubusercontent.com"
}

data "aws_iam_policy_document" "github_trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [data.aws_iam_openid_connect_provider.github.arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values = [
        "repo:${var.github_repository}:environment:security-nightly",
        "repo:${var.github_repository_with_ids}:environment:security-nightly",
      ]
    }
  }
}

resource "aws_iam_role" "github_security_read" {
  name                 = "${var.prefix}-github-security-read"
  assume_role_policy   = data.aws_iam_policy_document.github_trust.json
  max_session_duration = 3600
}

resource "aws_iam_role_policy" "github_security_read" {
  name = "read-only"
  role = aws_iam_role.github_security_read.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ReadSecurityResults"
        Effect   = "Allow"
        Action   = ["s3:GetObject"]
        Resource = ["${aws_s3_bucket.security.arn}/staging/*"]
      },
      {
        Sid       = "ListSecurityResults"
        Effect    = "Allow"
        Action    = ["s3:ListBucket"]
        Resource  = [aws_s3_bucket.security.arn]
        Condition = { StringLike = { "s3:prefix" = ["staging/*"] } }
      },
      {
        Sid      = "ShareGeneratedCases"
        Effect   = "Allow"
        Action   = ["s3:PutObject"]
        Resource = ["${aws_s3_bucket.security.arn}/staging/redteam/cases/*"]
      },
      {
        Sid      = "PullImageForScan"
        Effect   = "Allow"
        Action   = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:DescribeImages", "ecr:DescribeImageScanFindings"]
        Resource = [aws_ecr_repository.app.arn]
      },
      {
        Sid      = "RegistryLogin"
        Effect   = "Allow"
        Action   = ["ecr:GetAuthorizationToken"]
        Resource = ["*"]
      },
      {
        Sid    = "ReadLiveIdentity"
        Effect = "Allow"
        Action = ["iam:GetRole", "iam:GetRolePolicy", "iam:ListRolePolicies", "iam:ListAttachedRolePolicies",
        "iam:SimulatePrincipalPolicy"]
        Resource = [
          "arn:aws:iam::${local.account}:role/${var.prefix}-*",
        ]
      },
      {
        Sid      = "ReadPodIdentity"
        Effect   = "Allow"
        Action   = ["eks:ListPodIdentityAssociations", "eks:DescribePodIdentityAssociation", "eks:DescribeCluster"]
        Resource = [data.aws_eks_cluster.lab.arn, "arn:aws:eks:${var.region}:${local.account}:podidentityassociation/${var.cluster_name}/*"]
      },
      {
        Sid      = "ReadEdgeControls"
        Effect   = "Allow"
        Action   = ["wafv2:GetWebACL", "wafv2:ListResourcesForWebACL"]
        Resource = [aws_wafv2_web_acl.workspace.arn]
      },
      {
        Sid    = "ReadTableSettings"
        Effect = "Allow"
        Action = ["dynamodb:DescribeTable", "dynamodb:DescribeContinuousBackups"]
        Resource = concat(
          [for t in module.production.tables : t.arn],
          [for t in module.staging.tables : t.arn],
        )
      },
    ]
  })
}
