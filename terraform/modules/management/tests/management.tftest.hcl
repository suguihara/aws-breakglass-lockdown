mock_provider "aws" {
  mock_data "aws_organizations_organization" {
    defaults = {
      roots = [{ id = "r-abcd", arn = "arn:aws:organizations::222222222222:root/o-example/r-abcd", name = "Root", policy_types = [] }]
    }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_data "aws_region" {
    defaults = { region = "us-east-1" }
  }
}

variables {
  security_account_id       = "111111111111"
  actions_role_arn          = "arn:aws:iam::111111111111:role/breakglass-actions"
  breakglass_entry_role_arn = "arn:aws:iam::111111111111:role/BreakGlass-IR-Entry"
}

run "defaults" {
  command = apply

  assert {
    condition     = aws_organizations_organizational_unit.quarantine.parent_id == "r-abcd"
    error_message = "The Quarantine OU goes under the root."
  }

  assert {
    condition = jsondecode(aws_organizations_policy.quarantine.content).Statement[0].Condition.ArnNotLike["aws:PrincipalArn"] == [
      "arn:aws:iam::*:role/breakglass/BreakGlass-IR",
      "arn:aws:iam::*:role/breakglass/BreakGlassContainmentRole",
    ]
    error_message = "By default the SCP lets only the break-glass and containment roles, on their own path, through."
  }

  assert {
    condition     = jsondecode(aws_organizations_policy.protect_roles[0].content).Statement[0].Condition.ArnNotLike["aws:PrincipalArn"] == ["arn:aws:iam::*:role/stacksets-exec-*"]
    error_message = "Only the StackSet may change the break-glass roles."
  }

  assert {
    condition     = keys(aws_organizations_policy_attachment.protect_roles) == ["r-abcd"]
    error_message = "The protection SCP covers the whole organization by default."
  }

  assert {
    condition     = aws_cloudformation_stack_set.member_roles.auto_deployment[0].retain_stacks_on_account_removal
    error_message = "Accounts leaving the target OUs must keep the roles Unlock needs."
  }

  assert {
    condition     = jsondecode(aws_organizations_policy.quarantine.content).Statement[0].Condition.Null["aws:AssumedRoot"] == "true"
    error_message = "Root sessions from centralized root access must stay allowed."
  }

  assert {
    condition     = !strcontains(aws_iam_role_policy.org_quarantine.policy, "sts:AssumeRoot")
    error_message = "AssumeRoot is opt-in."
  }

  assert {
    condition     = aws_cloudformation_stack_instances.member_roles.deployment_targets[0].organizational_unit_ids == toset(["r-abcd"])
    error_message = "Member roles go to the whole organization by default."
  }

  assert {
    condition     = length(aws_iam_organizations_features.root_access) == 0
    error_message = "Organization root access settings are left alone by default."
  }
}

run "root_credentials_opt_in" {
  command = plan

  variables {
    delete_root_credentials = true
  }

  assert {
    condition     = strcontains(aws_iam_role_policy.org_quarantine.policy, "sts:AssumeRoot")
    error_message = "With the flag on, the quarantine role can call AssumeRoot."
  }
}
