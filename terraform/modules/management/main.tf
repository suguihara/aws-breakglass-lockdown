data "aws_organizations_organization" "this" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  partition = data.aws_partition.current.partition
  root_id   = data.aws_organizations_organization.this.roots[0].id
  tags      = merge({ Project = "aws-breakglass-lockdown" }, var.tags)

  breakglass_role_arns = [
    "arn:${local.partition}:iam::*:role${var.role_path}${var.breakglass_role_name}",
    "arn:${local.partition}:iam::*:role${var.role_path}${var.containment_role_name}",
  ]
  scp_exempt_principals = concat(
    local.breakglass_role_arns,
    [for p in var.scp_exempt_role_patterns : "arn:${local.partition}:iam::*:role/${p}"],
  )
}

# ---------------------------------------------------------------- Quarantine OU and its SCP
resource "aws_organizations_organizational_unit" "quarantine" {
  name      = var.quarantine_ou_name
  parent_id = local.root_id
  tags      = local.tags
}

# Denies every action to everyone in a quarantined account except the break-glass and containment roles,
# the incident response roles and root sessions opened through centralized root access (sts:AssumeRoot).
# Service-linked roles are not affected by SCPs.
resource "aws_organizations_policy" "quarantine" {
  name        = "${var.name_prefix}-quarantine"
  description = "Deny all except break-glass, containment and incident response roles"
  type        = "SERVICE_CONTROL_POLICY"
  content = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "DenyAllExceptIncidentResponse"
      Effect   = "Deny"
      Action   = "*"
      Resource = "*"
      Condition = {
        ArnNotLike = { "aws:PrincipalArn" = local.scp_exempt_principals }
        Null       = { "aws:AssumedRoot" = "true" }
      }
    }]
  })
  tags = local.tags
}

resource "aws_organizations_policy_attachment" "quarantine" {
  policy_id = aws_organizations_policy.quarantine.id
  target_id = aws_organizations_organizational_unit.quarantine.id
}

# ---------------------------------------------------------------- protection of the break-glass roles
# The quarantine SCP lets these roles through, so nobody but the StackSet may change their trust or
# permissions in any account. Service-managed StackSets act through stacksets-exec-* roles.
resource "aws_organizations_policy" "protect_roles" {
  count       = var.protect_breakglass_roles ? 1 : 0
  name        = "${var.name_prefix}-protect-roles"
  description = "Only the StackSet may change the break-glass and containment roles"
  type        = "SERVICE_CONTROL_POLICY"
  content = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "ProtectBreakGlassRoles"
      Effect = "Deny"
      Action = [
        "iam:AttachRolePolicy", "iam:DeleteRole", "iam:DeleteRolePermissionsBoundary", "iam:DeleteRolePolicy",
        "iam:DetachRolePolicy", "iam:PutRolePermissionsBoundary", "iam:PutRolePolicy", "iam:UpdateAssumeRolePolicy",
        "iam:UpdateRole", "iam:UpdateRoleDescription", "iam:TagRole", "iam:UntagRole",
      ]
      Resource = concat(local.breakglass_role_arns, var.protected_role_arn_patterns)
      Condition = {
        ArnNotLike = {
          "aws:PrincipalArn" = concat(["arn:${local.partition}:iam::*:role/stacksets-exec-*"], var.role_admin_principal_arns)
        }
      }
    }]
  })
  tags = local.tags
}

resource "aws_organizations_policy_attachment" "protect_roles" {
  for_each  = var.protect_breakglass_roles ? toset(length(var.protect_target_ids) > 0 ? var.protect_target_ids : [local.root_id]) : toset([])
  policy_id = aws_organizations_policy.protect_roles[0].id
  target_id = each.value
}

# ---------------------------------------------------------------- role the actions Lambda assumes here
resource "aws_iam_role" "org_quarantine" {
  name        = var.org_role_name
  description = "Moves accounts to and from the Quarantine OU for the break-glass automation"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = var.actions_role_arn }
      Action    = "sts:AssumeRole"
    }]
  })
  max_session_duration = 3600
  tags                 = local.tags
}

resource "aws_iam_role_policy" "org_quarantine" {
  name = "quarantine"
  role = aws_iam_role.org_quarantine.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      [
        {
          Sid      = "ReadOrganization"
          Effect   = "Allow"
          Action   = ["organizations:DescribeOrganization", "organizations:ListRoots", "organizations:ListParents", "organizations:ListOrganizationalUnitsForParent"]
          Resource = "*"
        },
        {
          Sid      = "MoveAccounts"
          Effect   = "Allow"
          Action   = "organizations:MoveAccount"
          Resource = "*"
        },
      ],
      var.delete_root_credentials ? [{
        Sid      = "DeleteMemberRootCredentials"
        Effect   = "Allow"
        Action   = "sts:AssumeRoot"
        Resource = "*"
      }] : [],
    )
  })
}

resource "aws_iam_organizations_features" "root_access" {
  count            = var.manage_centralized_root_access ? 1 : 0
  enabled_features = ["RootCredentialsManagement", "RootSessions"]
}

# ---------------------------------------------------------------- member account roles (StackSet)
resource "aws_cloudformation_stack_set" "member_roles" {
  name             = "${var.name_prefix}-member-roles"
  description      = "Break-glass containment and BreakGlass-IR roles"
  permission_model = "SERVICE_MANAGED"
  call_as          = var.stackset_call_as
  capabilities     = ["CAPABILITY_NAMED_IAM"]
  template_body    = file("${path.module}/templates/member-roles.yaml")

  parameters = {
    ActionsRoleArn         = var.actions_role_arn
    BreakGlassEntryRoleArn = var.breakglass_entry_role_arn
    ContainmentRoleName    = var.containment_role_name
    BreakGlassRoleName     = var.breakglass_role_name
    BreakGlassPolicyArns   = join(",", var.breakglass_role_policy_arns)
    RolePath               = var.role_path
  }

  auto_deployment {
    enabled                          = true
    retain_stacks_on_account_removal = true # an account moved out of the target OUs keeps the roles Unlock needs
  }

  operation_preferences {
    failure_tolerance_percentage = 10
    max_concurrent_percentage    = 25
    region_concurrency_type      = "PARALLEL"
  }

  managed_execution {
    active = true
  }

  lifecycle {
    ignore_changes = [administration_role_arn]
  }

  tags = local.tags
}

resource "aws_cloudformation_stack_instances" "member_roles" {
  stack_set_name = aws_cloudformation_stack_set.member_roles.name
  call_as        = var.stackset_call_as
  regions        = [coalesce(var.stackset_region, data.aws_region.current.region)]

  deployment_targets {
    organizational_unit_ids = length(var.stackset_target_ou_ids) > 0 ? var.stackset_target_ou_ids : [local.root_id]
  }

  operation_preferences {
    failure_tolerance_percentage = 10
    max_concurrent_percentage    = 25
  }
}
