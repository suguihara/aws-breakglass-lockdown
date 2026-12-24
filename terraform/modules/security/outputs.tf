output "actions_role_arn" {
  description = "Role of the actions Lambda. Pass it to the management module: the containment and quarantine roles trust it."
  value       = aws_iam_role.actions.arn
}

output "breakglass_entry_role_arn" {
  description = "Break-glass entry role. Pass it to the management module: the BreakGlass-IR role in each member account trusts it."
  value       = aws_iam_role.breakglass_entry.arn
}

output "lockdown_state_machine_arn" {
  description = "Start a manual lockdown here (see examples/requests)."
  value       = aws_sfn_state_machine.lockdown.arn
}

output "unlock_state_machine_arn" {
  description = "Start an unlock here with {\"incident_id\": \"...\"}."
  value       = aws_sfn_state_machine.unlock.arn
}

output "approval_api_url" {
  description = "URL for tools/approve.py --api."
  value       = local.approval_api_url
}

output "operator_policy_arn" {
  description = "Attach to the people who start executions (for example in an IAM Identity Center permission set)."
  value       = aws_iam_policy.operator.arn
}

output "approver_policy_arn" {
  description = "Attach to the people who approve gates. Use named identities, one per person."
  value       = aws_iam_policy.approver.arn
}

output "notification_topic_arn" {
  description = "Approval requests and summaries. Subscribe email, chat (Amazon Q Developer in chat applications) or a pager."
  value       = aws_sns_topic.main.arn
}

output "escalation_topic_arn" {
  description = "Timeouts and break-glass role use."
  value       = aws_sns_topic.escalation.arn
}

output "evidence_bucket" {
  description = "Evidence bucket (S3 Object Lock)."
  value       = aws_s3_bucket.evidence.id
}

output "state_table" {
  description = "DynamoDB table with incidents, actions taken and their original values."
  value       = aws_dynamodb_table.state.name
}

output "kms_key_arn" {
  description = "Key for the state table, evidence bucket and topics."
  value       = aws_kms_key.this.arn
}

output "event_bus_arn" {
  description = "Default event bus of the home Region; the alarm_region module forwards events here."
  value       = "arn:${local.partition}:events:${local.region}:${local.account_id}:event-bus/default"
}

output "events_dlq_url" {
  description = "Dead-letter queue for triggers and alerts EventBridge could not deliver. Any message here raised an alarm."
  value       = aws_sqs_queue.events_dlq.id
}

output "self_monitoring_alarms" {
  description = "CloudWatch alarms that page the escalation topic when the automation itself fails."
  value       = [for a in aws_cloudwatch_metric_alarm.self : a.alarm_name]
}
