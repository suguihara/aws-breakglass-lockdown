# Plan/apply against mocked providers: checks wiring and defaults without an AWS account.
mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111111111111" }
  }
  mock_data "aws_region" {
    defaults = { region = "us-east-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}" }
  }
  mock_resource "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:us-east-1:111111111111:key/00000000-0000-0000-0000-000000000000" }
  }
  mock_resource "aws_sns_topic" {
    defaults = { arn = "arn:aws:sns:us-east-1:111111111111:breakglass-topic" }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = { arn = "arn:aws:logs:us-east-1:111111111111:log-group:breakglass" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::111111111111:role/breakglass-role" }
  }
  mock_resource "aws_iam_policy" {
    defaults = { arn = "arn:aws:iam::111111111111:policy/breakglass-policy" }
  }
  mock_resource "aws_dynamodb_table" {
    defaults = { arn = "arn:aws:dynamodb:us-east-1:111111111111:table/breakglass-state" }
  }
  mock_resource "aws_s3_bucket" {
    defaults = { arn = "arn:aws:s3:::breakglass-evidence" }
  }
  mock_resource "aws_sfn_state_machine" {
    defaults = { arn = "arn:aws:states:us-east-1:111111111111:stateMachine:breakglass" }
  }
  mock_resource "aws_cloudwatch_event_rule" {
    defaults = { arn = "arn:aws:events:us-east-1:111111111111:rule/breakglass" }
  }
  mock_resource "aws_apigatewayv2_api" {
    defaults = { execution_arn = "arn:aws:execute-api:us-east-1:111111111111:abc123" }
  }
  mock_resource "aws_lambda_function" {
    defaults = {
      arn        = "arn:aws:lambda:us-east-1:111111111111:function:breakglass-actions"
      invoke_arn = "arn:aws:apigateway:us-east-1:lambda:path/2015-03-31/functions/arn:aws:lambda:us-east-1:111111111111:function:breakglass-approval/invocations"
    }
  }
  mock_resource "aws_sqs_queue" {
    defaults = {
      arn = "arn:aws:sqs:us-east-1:111111111111:breakglass-events-dlq"
      id  = "https://sqs.us-east-1.amazonaws.com/111111111111/breakglass-events-dlq"
    }
  }
  mock_resource "aws_apigatewayv2_stage" {
    defaults = { invoke_url = "https://abc123.execute-api.us-east-1.amazonaws.com/" }
  }
}

mock_provider "archive" {}

variables {
  management_account_id             = "222222222222"
  protected_account_ids             = ["333333333333"]
  breakglass_trusted_principal_arns = ["arn:aws:iam::111111111111:user/breakglass-emergency"]
}

run "defaults" {
  command = apply

  assert {
    condition     = jsondecode(aws_sfn_state_machine.lockdown.definition).StartAt == "Normalize"
    error_message = "Lockdown must start by normalizing the request."
  }

  assert {
    condition     = jsondecode(aws_sfn_state_machine.lockdown.definition).States.Tier3Gate.Parameters.Payload.required == 2
    error_message = "Tier 3 must need two approvals."
  }

  assert {
    condition     = jsondecode(aws_sfn_state_machine.unlock.definition).States.UnlockGate.Parameters.Payload.required == 2
    error_message = "Unlock must need two approvals."
  }

  assert {
    condition     = aws_lambda_function.actions.environment[0].variables.PROTECTED_ACCOUNTS == "111111111111,222222222222,333333333333"
    error_message = "Security, management and extra protected accounts must never be contained."
  }

  assert {
    condition     = aws_lambda_function.actions.environment[0].variables.AUTO_MAX_TIER == "1" && aws_lambda_function.actions.environment[0].variables.DELETE_ROOT_CREDENTIALS == "false"
    error_message = "Automatic runs stop at Tier 1 and root credentials are kept by default."
  }

  assert {
    condition     = aws_lambda_function.actions.environment[0].variables.APPROVAL_API_URL == "https://abc123.execute-api.us-east-1.amazonaws.com/approvals"
    error_message = "Approval URL must point at the approvals route."
  }

  assert {
    condition     = aws_lambda_function.actions.environment[0].variables.ROLE_PATH == "/breakglass/" && aws_lambda_function.actions.environment[0].variables.EXEMPT_ROLE_PATTERNS == "[]"
    error_message = "Only roles on the break-glass path are exempt by default."
  }

  assert {
    condition     = jsondecode(aws_sfn_state_machine.lockdown.definition).States.Tier2.Parameters.Payload["execution_id.$"] == "$$.Execution.Id"
    error_message = "Disruptive steps must pass the execution so the Lambda can check its approval."
  }

  assert {
    condition     = aws_apigatewayv2_route.approvals.authorization_type == "AWS_IAM"
    error_message = "The approval API must only accept IAM-signed requests."
  }

  assert {
    condition     = aws_cloudwatch_event_rule.breakglass_use.state == "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"
    error_message = "AssumeRole is read-only: the alarm rule must receive read-only management events."
  }

  assert {
    condition     = aws_s3_bucket_object_lock_configuration.evidence.rule[0].default_retention[0].mode == "GOVERNANCE"
    error_message = "Evidence must be locked by default."
  }

  assert {
    condition = alltrue([
      for t in [aws_cloudwatch_event_target.guardduty, aws_cloudwatch_event_target.breakglass_use, aws_cloudwatch_event_target.execution_status] :
      t.dead_letter_config[0].arn == aws_sqs_queue.events_dlq.arn && t.retry_policy[0].maximum_event_age_in_seconds == 3600
    ])
    error_message = "Every EventBridge target must retry and keep what it could not deliver in the dead-letter queue."
  }

  assert {
    condition     = toset(jsondecode(aws_cloudwatch_event_rule.execution_status.event_pattern).detail.status) == toset(["FAILED", "TIMED_OUT", "ABORTED"])
    error_message = "Failed, timed-out and aborted executions must page the escalation topic."
  }

  assert {
    condition     = length(aws_cloudwatch_metric_alarm.self) == 4 && alltrue([for a in aws_cloudwatch_metric_alarm.self : contains(a.alarm_actions, aws_sns_topic.escalation.arn)])
    error_message = "The four self-monitoring alarms must notify the escalation topic."
  }
}

run "auto_trigger_off" {
  command = plan

  variables {
    auto_trigger_enabled = false
  }

  assert {
    condition     = aws_cloudwatch_event_rule.guardduty.state == "DISABLED"
    error_message = "The GuardDuty rule must be disabled when auto trigger is off."
  }
}

run "rejects_bad_tier" {
  command = plan

  variables {
    auto_max_tier = 4
  }

  expect_failures = [var.auto_max_tier]
}

run "needs_breakglass_principal" {
  command = plan

  variables {
    breakglass_trusted_principal_arns = []
  }

  expect_failures = [var.breakglass_trusted_principal_arns]
}

run "rejects_bad_retry" {
  command = plan

  variables {
    event_retry_max_age_seconds = 30
  }

  expect_failures = [var.event_retry_max_age_seconds]
}
