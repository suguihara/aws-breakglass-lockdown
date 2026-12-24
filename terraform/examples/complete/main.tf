# Complete deployment: security account (automation), management account (Quarantine OU, SCP, member
# roles) and one extra Region forwarding events to the home Region.
#
# Apply order matters: the member roles and the quarantine role trust roles created by the security
# module, so apply the security module first:
#   terraform apply -target=module.security
#   terraform apply

terraform {
  required_version = ">= 1.6"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.0, < 7.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = ">= 2.4"
    }
  }
}

provider "aws" {
  alias   = "security"
  region  = var.home_region
  profile = var.security_profile
}

provider "aws" {
  alias   = "security_secondary"
  region  = var.secondary_region
  profile = var.security_profile
}

provider "aws" {
  alias   = "management"
  region  = var.home_region
  profile = var.management_profile
}

module "security" {
  source    = "../../modules/security"
  providers = { aws = aws.security }

  management_account_id             = var.management_account_id
  protected_account_ids             = var.protected_account_ids
  default_regions                   = [var.home_region, var.secondary_region]
  breakglass_trusted_principal_arns = var.breakglass_trusted_principal_arns
  notification_emails               = var.notification_emails
  escalation_emails                 = var.escalation_emails
  case_watchers                     = var.case_watchers
  auto_max_tier                     = 1
}

module "management" {
  source    = "../../modules/management"
  providers = { aws = aws.management }

  security_account_id       = var.security_account_id
  actions_role_arn          = module.security.actions_role_arn
  breakglass_entry_role_arn = module.security.breakglass_entry_role_arn
}

module "alarm_secondary" {
  source    = "../../modules/alarm_region"
  providers = { aws = aws.security_secondary }

  home_event_bus_arn        = module.security.event_bus_arn
  breakglass_entry_role_arn = module.security.breakglass_entry_role_arn
}
