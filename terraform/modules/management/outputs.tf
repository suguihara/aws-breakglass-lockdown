output "quarantine_ou_id" {
  description = "Quarantine OU. Do not move accounts here by hand during an incident: use the Lockdown state machine so the original OU is recorded."
  value       = aws_organizations_organizational_unit.quarantine.id
}

output "quarantine_scp_id" {
  description = "Quarantine SCP attached to the OU."
  value       = aws_organizations_policy.quarantine.id
}

output "org_quarantine_role_arn" {
  description = "Role the actions Lambda assumes for Organizations calls."
  value       = aws_iam_role.org_quarantine.arn
}

output "member_roles_stack_set" {
  description = "StackSet that creates the containment and BreakGlass-IR roles in member accounts."
  value       = aws_cloudformation_stack_set.member_roles.name
}
