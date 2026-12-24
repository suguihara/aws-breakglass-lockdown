# Deploy once per extra Region in the security account (provider alias per Region). Forwards GuardDuty
# findings and break-glass entry role use from this Region to the home Region's default event bus, where
# the security module's rules act on them.

variable "name_prefix" {
  description = "Same prefix as the security module."
  type        = string
  default     = "breakglass"
}

variable "home_event_bus_arn" {
  description = "event_bus_arn output of the security module."
  type        = string
}

variable "breakglass_entry_role_arn" {
  description = "breakglass_entry_role_arn output of the security module."
  type        = string
}

variable "forwarder_role_arn" {
  description = "Role EventBridge uses to put events on the home bus. Create it once (forwarder_role output of the first alarm_region instance) and pass it to the others; leave empty to create one here."
  type        = string
  default     = ""
}

variable "min_severity" {
  description = "Same as auto_trigger_min_severity in the security module."
  type        = number
  default     = 7
}

variable "alarm_topic_arn" {
  description = "SNS topic in this Region that the dead-letter alarm notifies. Empty means no alarm; the queue still keeps what could not be forwarded."
  type        = string
  default     = ""
}

variable "event_retry_max_age_seconds" {
  description = "How long EventBridge keeps retrying a forward before sending it to the dead-letter queue."
  type        = number
  default     = 3600
}

variable "event_retry_attempts" {
  description = "Retries EventBridge makes for a forward before sending it to the dead-letter queue."
  type        = number
  default     = 10
}

variable "tags" {
  description = "Tags added to every resource."
  type        = map(string)
  default     = {}
}

data "aws_region" "current" {}

locals {
  region = data.aws_region.current.region
  tags   = merge({ Project = "aws-breakglass-lockdown" }, var.tags)
  role   = var.forwarder_role_arn != "" ? var.forwarder_role_arn : aws_iam_role.forwarder[0].arn
}

resource "aws_iam_role" "forwarder" {
  count = var.forwarder_role_arn == "" ? 1 : 0
  name  = "${var.name_prefix}-forwarder-${local.region}"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  tags = local.tags
}

resource "aws_iam_role_policy" "forwarder" {
  count = var.forwarder_role_arn == "" ? 1 : 0
  name  = "put-events-home-bus"
  role  = aws_iam_role.forwarder[0].id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "events:PutEvents", Resource = var.home_event_bus_arn }]
  })
}

resource "aws_cloudwatch_event_rule" "guardduty" {
  name        = "${var.name_prefix}-guardduty-forward"
  description = "Forward GuardDuty findings to the home Region"
  event_pattern = jsonencode({
    source        = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
    detail        = { severity = [{ numeric = [">=", var.min_severity] }] }
  })
  tags = local.tags
}

resource "aws_cloudwatch_event_target" "guardduty" {
  rule     = aws_cloudwatch_event_rule.guardduty.name
  arn      = var.home_event_bus_arn
  role_arn = local.role

  dead_letter_config {
    arn = aws_sqs_queue.dlq.arn
  }

  retry_policy {
    maximum_event_age_in_seconds = var.event_retry_max_age_seconds
    maximum_retry_attempts       = var.event_retry_attempts
  }
}

resource "aws_cloudwatch_event_rule" "breakglass_use" {
  name        = "${var.name_prefix}-breakglass-use-forward"
  description = "Forward break-glass entry role use to the home Region"
  state       = "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"
  event_pattern = jsonencode({
    source        = ["aws.sts"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource       = ["sts.amazonaws.com"]
      eventName         = ["AssumeRole"]
      requestParameters = { roleArn = [var.breakglass_entry_role_arn] }
    }
  })
  tags = local.tags
}

resource "aws_cloudwatch_event_target" "breakglass_use" {
  rule     = aws_cloudwatch_event_rule.breakglass_use.name
  arn      = var.home_event_bus_arn
  role_arn = local.role

  dead_letter_config {
    arn = aws_sqs_queue.dlq.arn
  }

  retry_policy {
    maximum_event_age_in_seconds = var.event_retry_max_age_seconds
    maximum_retry_attempts       = var.event_retry_attempts
  }
}

# ---------------------------------------------------------------- forwards EventBridge could not deliver
resource "aws_sqs_queue" "dlq" {
  name                      = "${var.name_prefix}-forward-dlq"
  message_retention_seconds = 1209600
  sqs_managed_sse_enabled   = true
  tags                      = local.tags
}

resource "aws_sqs_queue_policy" "dlq" {
  queue_url = aws_sqs_queue.dlq.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "EventBridgeDeadLetters"
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = "sqs:SendMessage"
      Resource  = aws_sqs_queue.dlq.arn
      Condition = { ArnEquals = { "aws:SourceArn" = [aws_cloudwatch_event_rule.guardduty.arn, aws_cloudwatch_event_rule.breakglass_use.arn] } }
    }]
  })
}

resource "aws_cloudwatch_metric_alarm" "dlq" {
  count               = var.alarm_topic_arn == "" ? 0 : 1
  alarm_name          = "${var.name_prefix}-forward-dlq-${local.region}"
  alarm_description   = "A GuardDuty finding or a break-glass role use in ${local.region} was not forwarded to the home Region"
  namespace           = "AWS/SQS"
  metric_name         = "ApproximateNumberOfMessagesVisible"
  dimensions          = { QueueName = aws_sqs_queue.dlq.name }
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [var.alarm_topic_arn]
  tags                = local.tags
}

output "dlq_url" {
  description = "Dead-letter queue for forwards that EventBridge could not deliver."
  value       = aws_sqs_queue.dlq.id
}

output "forwarder_role" {
  description = "Forwarder role ARN, reusable by the other Regions."
  value       = local.role
}
