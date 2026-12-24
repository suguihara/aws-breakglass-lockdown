output "lockdown_state_machine_arn" {
  value = module.security.lockdown_state_machine_arn
}

output "unlock_state_machine_arn" {
  value = module.security.unlock_state_machine_arn
}

output "approval_api_url" {
  value = module.security.approval_api_url
}

output "operator_policy_arn" {
  value = module.security.operator_policy_arn
}

output "approver_policy_arn" {
  value = module.security.approver_policy_arn
}

output "quarantine_ou_id" {
  value = module.management.quarantine_ou_id
}
