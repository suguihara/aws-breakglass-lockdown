variable "name_prefix" {
  description = "Prefix for resource names in the management account."
  type        = string
  default     = "breakglass"
}

variable "security_account_id" {
  description = "Security (incident response) account where the security module runs."
  type        = string

  validation {
    condition     = can(regex("^\\d{12}$", var.security_account_id))
    error_message = "Must be a 12-digit account ID."
  }
}

variable "actions_role_arn" {
  description = "actions_role_arn output of the security module."
  type        = string
}

variable "breakglass_entry_role_arn" {
  description = "breakglass_entry_role_arn output of the security module."
  type        = string
}

variable "quarantine_ou_name" {
  description = "Name of the Quarantine OU, created under the organization root. Must match the security module."
  type        = string
  default     = "Quarantine"
}

variable "org_role_name" {
  description = "Name of the role the actions Lambda assumes for Organizations calls. Must match the security module."
  type        = string
  default     = "BreakGlassOrgQuarantineRole"
}

variable "containment_role_name" {
  description = "Containment role created in every member account. Must match the security module."
  type        = string
  default     = "BreakGlassContainmentRole"
}

variable "breakglass_role_name" {
  description = "Break-glass role created in every member account. Must match the security module."
  type        = string
  default     = "BreakGlass-IR"
}

variable "scp_exempt_role_patterns" {
  description = "Extra role name patterns (IAM ARN wildcards, any path) the quarantine SCP lets through, in addition to the break-glass and containment roles on role_path. Empty by default: a wildcard such as AWSSecurityIncidentResponse* also matches roles an attacker creates. Add the exact AWS Security Incident Response role names from your accounts, and protect them with protected_role_arn_patterns."
  type        = list(string)
  default     = []
}

variable "role_path" {
  description = "IAM path of the member roles. Must match the security module."
  type        = string
  default     = "/breakglass/"

  validation {
    condition     = can(regex("^/([A-Za-z0-9+=,.@_-]+/)+$", var.role_path))
    error_message = "Use an IAM path such as /breakglass/."
  }
}

variable "protect_breakglass_roles" {
  description = "Attach an SCP that stops anyone except the StackSet from changing or deleting roles on role_path (and protected_role_arn_patterns), so an attacker cannot edit the trust of a role the quarantine lets through."
  type        = bool
  default     = true
}

variable "protect_target_ids" {
  description = "Where the protection SCP is attached. Empty means the organization root."
  type        = list(string)
  default     = []
}

variable "protected_role_arn_patterns" {
  description = "More role ARN patterns the protection SCP covers, such as the exact AWS Security Incident Response roles you exempt."
  type        = list(string)
  default     = []
}

variable "role_admin_principal_arns" {
  description = "Principals allowed to change the protected roles besides the StackSet execution role (stacksets-exec-*)."
  type        = list(string)
  default     = []
}

variable "breakglass_role_policy_arns" {
  description = "Managed policies for the BreakGlass-IR role in member accounts."
  type        = list(string)
  default     = ["arn:aws:iam::aws:policy/AdministratorAccess"]
}

variable "stackset_target_ou_ids" {
  description = "OUs (or the root ID) whose accounts get the member roles. Empty means the whole organization (root). The management account itself never gets them: service-managed StackSets skip it."
  type        = list(string)
  default     = []
}

variable "stackset_region" {
  description = "Region where the StackSet instances run. IAM is global, so one Region is enough. Empty means the provider's Region."
  type        = string
  default     = ""
}

variable "stackset_call_as" {
  description = "SELF from the management account, or DELEGATED_ADMIN from a CloudFormation delegated administrator."
  type        = string
  default     = "SELF"
}

variable "delete_root_credentials" {
  description = "Let the quarantine role call sts:AssumeRoot to delete member root credentials in Tier 3. Must match the security module."
  type        = bool
  default     = false
}

variable "manage_centralized_root_access" {
  description = "Turn on centralized root access (RootCredentialsManagement and RootSessions) for the organization. Needs trusted access for IAM in AWS Organizations first. Leave false if another stack manages it."
  type        = bool
  default     = false
}

variable "tags" {
  description = "Tags added to every resource."
  type        = map(string)
  default     = {}
}
