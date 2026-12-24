# Self-monitoring: the automation must say so when it fails, during the incident it was started for.
# Failed, timed-out or aborted executions, Lambda errors, approval API errors and events that EventBridge
# could not deliver all page the escalation topic.

# ---------------------------------------------------------------- dead-letter queue for EventBridge targets
resource "aws_sqs_queue" "events_dlq" {
  name                      = "${local.prefix}-events-dlq"
  message_retention_seconds = 1209600 # 14 days, the maximum
  sqs_managed_sse_enabled   = true
  tags                      = local.tags
}

data "aws_iam_policy_document" "events_dlq" {
  statement {
    sid       = "EventBridgeDeadLetters"
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.events_dlq.arn]
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values = [
        aws_cloudwatch_event_rule.guardduty.arn,
        aws_cloudwatch_event_rule.breakglass_use.arn,
        aws_cloudwatch_event_rule.execution_status.arn,
      ]
    }
  }
}

resource "aws_sqs_queue_policy" "events_dlq" {
  queue_url = aws_sqs_queue.events_dlq.id
  policy    = data.aws_iam_policy_document.events_dlq.json
}

# ---------------------------------------------------------------- failed, timed-out and aborted executions
resource "aws_cloudwatch_event_rule" "execution_status" {
  name        = "${local.prefix}-execution-status"
  description = "Page the escalation topic when a Lockdown or Unlock execution fails, times out or is aborted"
  event_pattern = jsonencode({
    source        = ["aws.states"]
    "detail-type" = ["Step Functions Execution Status Change"]
    detail = {
      status          = ["FAILED", "TIMED_OUT", "ABORTED"]
      stateMachineArn = [aws_sfn_state_machine.lockdown.arn, aws_sfn_state_machine.unlock.arn]
    }
  })
  tags = local.tags
}

resource "aws_cloudwatch_event_target" "execution_status" {
  rule = aws_cloudwatch_event_rule.execution_status.name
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
      status    = "$.detail.status"
      execution = "$.detail.executionArn"
      time      = "$.time"
    }
    input_template = "\"Break-glass execution <execution> ended with status <status> at <time>. Containment or unlock may be incomplete: check the execution history and the incident record now.\""
  }
}

# ---------------------------------------------------------------- alarms
locals {
  alarms = {
    actions-errors = {
      description = "The actions Lambda returned an error (containment, evidence or unlock step)"
      namespace   = "AWS/Lambda"
      metric      = "Errors"
      dimensions  = { FunctionName = aws_lambda_function.actions.function_name }
    }
    approval-errors = {
      description = "The approval Lambda returned an error"
      namespace   = "AWS/Lambda"
      metric      = "Errors"
      dimensions  = { FunctionName = aws_lambda_function.approval.function_name }
    }
    approval-api-5xx = {
      description = "The approval API answered with a server error"
      namespace   = "AWS/ApiGateway"
      metric      = "5xx"
      dimensions  = { ApiId = aws_apigatewayv2_api.approvals.id }
    }
    events-dlq = {
      description = "EventBridge could not deliver a trigger or a notification; read the dead-letter queue"
      namespace   = "AWS/SQS"
      metric      = "ApproximateNumberOfMessagesVisible"
      dimensions  = { QueueName = aws_sqs_queue.events_dlq.name }
    }
  }
}

resource "aws_cloudwatch_metric_alarm" "self" {
  for_each = local.alarms

  alarm_name          = "${local.prefix}-${each.key}"
  alarm_description   = each.value.description
  namespace           = each.value.namespace
  metric_name         = each.value.metric
  dimensions          = each.value.dimensions
  statistic           = each.value.metric == "ApproximateNumberOfMessagesVisible" ? "Maximum" : "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.escalation.arn]
  ok_actions          = [aws_sns_topic.escalation.arn]
  tags                = local.tags
}
