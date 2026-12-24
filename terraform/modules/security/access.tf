# ---------------------------------------------------------------- automatic trigger from GuardDuty
# The security account should be the GuardDuty delegated administrator, so findings from every member
# account reach this account's event bus. Findings from other Regions arrive through the alarm_region module.
resource "aws_iam_role" "events" {
  name = "${local.prefix}-events"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = { StringEquals = { "aws:SourceAccount" = local.account_id } }
    }]
  })
  tags = local.tags
}

resource "aws_iam_role_policy" "events" {
  name = "start-lockdown"
  role = aws_iam_role.events.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "states:StartExecution", Resource = aws_sfn_state_machine.lockdown.arn }]
  })
}

resource "aws_cloudwatch_event_rule" "guardduty" {
  name        = "${local.prefix}-guardduty"
  description = "GuardDuty findings at or above severity ${var.auto_trigger_min_severity} start the lockdown (Tier 1)"
  state       = var.auto_trigger_enabled ? "ENABLED" : "DISABLED"
  event_pattern = jsonencode({
    source        = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
    detail        = { severity = [{ numeric = [">=", var.auto_trigger_min_severity] }] }
  })
  tags = local.tags
}

resource "aws_cloudwatch_event_target" "guardduty" {
  rule     = aws_cloudwatch_event_rule.guardduty.name
  arn      = aws_sfn_state_machine.lockdown.arn
  role_arn = aws_iam_role.events.arn

  dead_letter_config {
    arn = aws_sqs_queue.events_dlq.arn
  }

  retry_policy {
    maximum_event_age_in_seconds = var.event_retry_max_age_seconds
    maximum_retry_attempts       = var.event_retry_attempts
  }
}

# ---------------------------------------------------------------- break-glass entry role
# Responders assume this role (with MFA), then the BreakGlass-IR role in the affected account. Keep the
# trusted principals independent of the corporate identity provider, which may be the thing compromised.
data "aws_iam_policy_document" "breakglass_trust" {
  statement {
    actions = ["sts:AssumeRole", "sts:SetSourceIdentity"]
    principals {
      type        = "AWS"
      identifiers = var.breakglass_trusted_principal_arns
    }
    dynamic "condition" {
      for_each = var.breakglass_require_mfa ? [1] : []
      content {
        test     = "Bool"
        variable = "aws:MultiFactorAuthPresent"
        values   = ["true"]
      }
    }
  }
}

resource "aws_iam_role" "breakglass_entry" {
  name                 = var.breakglass_entry_role_name
  description          = "Break-glass entry point; every use alerts the escalation topic"
  assume_role_policy   = data.aws_iam_policy_document.breakglass_trust.json
  max_session_duration = 3600
  tags                 = local.tags
}

resource "aws_iam_role_policy" "breakglass_entry" {
  name = "breakglass-entry"
  role = aws_iam_role.breakglass_entry.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "AssumeBreakGlassInMemberAccounts"
        Effect   = "Allow"
        Action   = "sts:AssumeRole"
        Resource = "arn:${local.partition}:iam::*:role${var.role_path}${var.breakglass_role_name}"
      },
      {
        Sid      = "ReadEvidence"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:ListBucket"]
        Resource = [aws_s3_bucket.evidence.arn, "${aws_s3_bucket.evidence.arn}/*"]
      },
      {
        Sid      = "DecryptEvidence"
        Effect   = "Allow"
        Action   = "kms:Decrypt"
        Resource = aws_kms_key.this.arn
      },
    ]
  })
}

resource "aws_iam_role_policy_attachment" "breakglass_entry_operator" {
  role       = aws_iam_role.breakglass_entry.name
  policy_arn = aws_iam_policy.operator.arn
}

# AssumeRole is a read-only management event, so the rule must opt in to read-only events. The trail in
# this account must log read-only management events (ReadWriteType All or ReadOnly).
resource "aws_cloudwatch_event_rule" "breakglass_use" {
  name        = "${local.prefix}-breakglass-use"
  description = "Alert on every assumption of the break-glass entry role"
  state       = "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"
  event_pattern = jsonencode({
    source        = ["aws.sts"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource       = ["sts.amazonaws.com"]
      eventName         = ["AssumeRole"]
      requestParameters = { roleArn = [aws_iam_role.breakglass_entry.arn] }
    }
  })
  tags = local.tags
}

resource "aws_cloudwatch_event_target" "breakglass_use" {
  rule = aws_cloudwatch_event_rule.breakglass_use.name
  arn  = aws_sns_topic.escalation.arn

  dead_letter_config {
    arn = aws_sqs_queue.events_dlq.arn
  }

  retry_policy {
    maximum_event_age_in_seconds = var.event_retry_max_age_seconds
    maximum_retry_attempts       = var.event_retry_attempts
  }

  input_transformer {
    input_paths = {
      who     = "$.detail.userIdentity.arn"
      ip      = "$.detail.sourceIPAddress"
      time    = "$.time"
      region  = "$.region"
      session = "$.detail.requestParameters.roleSessionName"
    }
    input_template = "\"Break-glass entry role assumed by <who> (session <session>) from <ip> at <time>, Region <region>. If this is not a declared incident, treat it as one.\""
  }
}

# ---------------------------------------------------------------- policies for people
# Operators start executions; approvers sign approval requests. Give approvers named identities
# (IAM Identity Center users or IAM users): the API counts distinct caller ARNs, and a shared role whose
# callers pick their own session names would let one person approve twice.
resource "aws_iam_policy" "operator" {
  name        = "${local.prefix}-operator"
  description = "Start and follow break-glass lockdown and unlock executions"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "StartExecutions"
        Effect   = "Allow"
        Action   = "states:StartExecution"
        Resource = [aws_sfn_state_machine.lockdown.arn, aws_sfn_state_machine.unlock.arn]
      },
      {
        Sid    = "FollowExecutions"
        Effect = "Allow"
        Action = ["states:DescribeExecution", "states:GetExecutionHistory", "states:ListExecutions", "states:DescribeStateMachine"]
        Resource = [
          aws_sfn_state_machine.lockdown.arn, aws_sfn_state_machine.unlock.arn,
          "arn:${local.partition}:states:${local.region}:${local.account_id}:execution:${aws_sfn_state_machine.lockdown.name}:*",
          "arn:${local.partition}:states:${local.region}:${local.account_id}:execution:${aws_sfn_state_machine.unlock.name}:*",
        ]
      },
    ]
  })
  tags = local.tags
}

resource "aws_iam_policy" "approver" {
  name        = "${local.prefix}-approver"
  description = "Approve or reject break-glass gates through the IAM-authenticated approval API"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "execute-api:Invoke"
      Resource = "${aws_apigatewayv2_api.approvals.execution_arn}/*/POST/approvals"
    }]
  })
  tags = local.tags
}
