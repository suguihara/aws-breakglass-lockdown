data "archive_file" "lambda" {
  type        = "zip"
  source_dir  = "${path.module}/../../../lambda"
  output_path = "${path.module}/.build/breakglass-lambda.zip"
  excludes    = ["**/__pycache__/**", "**/*.pyc"]
}

data "aws_iam_policy_document" "lambda_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

# ---------------------------------------------------------------- actions function (called by the state machines)
resource "aws_iam_role" "actions" {
  name               = "${local.prefix}-actions"
  assume_role_policy = data.aws_iam_policy_document.lambda_trust.json
  tags               = local.tags
}

data "aws_iam_policy_document" "actions" {
  statement {
    sid     = "AssumeContainmentAndQuarantineRoles"
    actions = ["sts:AssumeRole"]
    resources = [
      "arn:${local.partition}:iam::*:role${var.role_path}${var.containment_role_name}",
      local.org_role_arn,
    ]
  }

  statement {
    sid       = "State"
    actions   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:Query"]
    resources = [aws_dynamodb_table.state.arn]
  }

  statement {
    sid       = "Evidence"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.evidence.arn}/*"]
  }

  statement {
    sid       = "Encryption"
    actions   = ["kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey*", "kms:DescribeKey"]
    resources = [aws_kms_key.this.arn]
  }

  statement {
    sid       = "Notify"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.main.arn, aws_sns_topic.escalation.arn]
  }

  statement {
    sid       = "ResumeAlreadyApprovedGates"
    actions   = ["states:SendTaskSuccess"]
    resources = ["*"]
  }

  statement {
    sid       = "IncidentResponseCase"
    actions   = ["security-ir:CreateCase", "security-ir:CreateCaseComment"]
    resources = ["*"]
  }

  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.actions.arn}:*"]
  }
}

resource "aws_iam_role_policy" "actions" {
  name   = "breakglass-actions"
  role   = aws_iam_role.actions.id
  policy = data.aws_iam_policy_document.actions.json
}

resource "aws_cloudwatch_log_group" "actions" {
  name              = "/aws/lambda/${local.prefix}-actions"
  retention_in_days = var.log_retention_days
  tags              = local.tags
}

resource "aws_lambda_function" "actions" {
  function_name    = "${local.prefix}-actions"
  description      = "Break-glass tiers, approvals requests and rollback"
  role             = aws_iam_role.actions.arn
  runtime          = var.lambda_runtime
  handler          = "breakglass.handler.handler"
  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256
  timeout          = 900
  memory_size      = 512

  environment {
    variables = {
      TABLE_NAME                = aws_dynamodb_table.state.name
      EVIDENCE_BUCKET           = aws_s3_bucket.evidence.id
      TOPIC_ARN                 = aws_sns_topic.main.arn
      ESCALATION_TOPIC_ARN      = aws_sns_topic.escalation.arn
      CONTAINMENT_ROLE_NAME     = var.containment_role_name
      ROLE_PATH                 = var.role_path
      BREAKGLASS_ROLE_NAME      = var.breakglass_role_name
      ORG_ROLE_ARN              = local.org_role_arn
      QUARANTINE_OU_NAME        = var.quarantine_ou_name
      PROTECTED_ACCOUNTS        = join(",", local.protected_accounts)
      DEFAULT_REGIONS           = join(",", distinct(concat([local.region], var.default_regions)))
      PARTITION                 = local.partition
      AUTO_MAX_TIER             = tostring(var.auto_max_tier)
      MAX_ESCALATIONS           = tostring(var.max_escalations)
      CASE_PROVIDER             = var.case_provider
      CASE_RESOLVER             = var.case_resolver
      CASE_WATCHERS             = jsonencode(local.case_watchers)
      APPROVAL_API_URL          = local.approval_api_url
      DELETE_ROOT_CREDENTIALS   = tostring(var.delete_root_credentials)
      MEMORY_CAPTURE_DOCUMENT   = var.memory_capture_document
      MEMORY_CAPTURE_PARAMETERS = jsonencode(var.memory_capture_parameters)
      EXEMPT_ROLE_PATTERNS      = jsonencode(var.exempt_role_patterns)
      EVENT_HISTORY_MAX         = tostring(var.event_history_max)
    }
  }

  depends_on = [aws_cloudwatch_log_group.actions, aws_iam_role_policy.actions]
  tags       = local.tags
}

# ---------------------------------------------------------------- approval function (behind the IAM-authenticated API)
resource "aws_iam_role" "approval" {
  name               = "${local.prefix}-approval"
  assume_role_policy = data.aws_iam_policy_document.lambda_trust.json
  tags               = local.tags
}

data "aws_iam_policy_document" "approval" {
  statement {
    sid       = "State"
    actions   = ["dynamodb:GetItem", "dynamodb:UpdateItem"]
    resources = [aws_dynamodb_table.state.arn]
  }

  statement {
    sid       = "ResumeExecutions"
    actions   = ["states:SendTaskSuccess", "states:SendTaskFailure"]
    resources = ["*"]
  }

  statement {
    sid       = "Encryption"
    actions   = ["kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey*"]
    resources = [aws_kms_key.this.arn]
  }

  statement {
    sid       = "Notify"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.main.arn]
  }

  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.approval.arn}:*"]
  }
}

resource "aws_iam_role_policy" "approval" {
  name   = "breakglass-approval"
  role   = aws_iam_role.approval.id
  policy = data.aws_iam_policy_document.approval.json
}

resource "aws_cloudwatch_log_group" "approval" {
  name              = "/aws/lambda/${local.prefix}-approval"
  retention_in_days = var.log_retention_days
  tags              = local.tags
}

resource "aws_lambda_function" "approval" {
  function_name    = "${local.prefix}-approval"
  description      = "Records approvals from distinct IAM identities and resumes the state machines"
  role             = aws_iam_role.approval.arn
  runtime          = var.lambda_runtime
  handler          = "breakglass.handler.approval_api"
  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256
  timeout          = 30
  memory_size      = 256

  environment {
    variables = {
      TABLE_NAME           = aws_dynamodb_table.state.name
      TOPIC_ARN            = aws_sns_topic.main.arn
      ESCALATION_TOPIC_ARN = aws_sns_topic.escalation.arn
    }
  }

  depends_on = [aws_cloudwatch_log_group.approval, aws_iam_role_policy.approval]
  tags       = local.tags
}
