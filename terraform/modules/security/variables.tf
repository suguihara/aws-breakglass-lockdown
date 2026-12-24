variable "name_prefix" {
  description = "Prefix for every resource name in the security account."
  type        = string
  default     = "breakglass"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,24}$", var.name_prefix))
    error_message = "Use 3 to 25 lowercase letters, digits or hyphens, starting with a letter."
  }
}

variable "management_account_id" {
  description = "AWS Organizations management account ID. Always protected from containment."
  type        = string

  validation {
    condition     = can(regex("^\\d{12}$", var.management_account_id))
    error_message = "Must be a 12-digit account ID."
  }
}

variable "protected_account_ids" {
  description = "Extra accounts the automation must never contain, such as Log Archive. The management and security accounts are always added."
  type        = list(string)
  default     = []
}

variable "default_regions" {
  description = "Regions Tier 1 checks when a manual request names none. The home Region is always included for GuardDuty-triggered incidents."
  type        = list(string)
  default     = []
}

variable "role_path" {
  description = "IAM path of the member roles the StackSet creates. Break-glass roles are exempt from Tier 3 and the quarantine SCP only on this path. Must match the management module."
  type        = string
  default     = "/breakglass/"

  validation {
    condition     = can(regex("^/([A-Za-z0-9+=,.@_-]+/)+$", var.role_path))
    error_message = "Use an IAM path such as /breakglass/."
  }
}

variable "containment_role_name" {
  description = "Name of the role the StackSet creates in every member account for the automation."
  type        = string
  default     = "BreakGlassContainmentRole"
}

variable "breakglass_role_name" {
  description = "Name of the break-glass role the StackSet creates in every member account."
  type        = string
  default     = "BreakGlass-IR"
}

variable "breakglass_entry_role_name" {
  description = "Name of the break-glass entry role in the security account, assumed by responders."
  type        = string
  default     = "BreakGlass-IR-Entry"
}

variable "breakglass_trusted_principal_arns" {
  description = "IAM principals allowed to assume the break-glass entry role, such as the emergency IAM user. Keep this independent of the corporate IdP."
  type        = list(string)

  validation {
    condition     = length(var.breakglass_trusted_principal_arns) > 0
    error_message = "Name at least one principal for the break-glass entry role."
  }
}

variable "breakglass_require_mfa" {
  description = "Require MFA (aws:MultiFactorAuthPresent) to assume the break-glass entry role."
  type        = bool
  default     = true
}

variable "org_role_name" {
  description = "Name of the role the management module creates for the quarantine actions."
  type        = string
  default     = "BreakGlassOrgQuarantineRole"
}

variable "quarantine_ou_name" {
  description = "Name of the Quarantine OU created by the management module, directly under the organization root."
  type        = string
  default     = "Quarantine"
}

variable "exempt_role_patterns" {
  description = "Role name patterns (fnmatch) whose sessions Tier 3 does not revoke, in addition to the break-glass and containment roles on role_path. Empty by default: an attacker who can create roles can also create one with a matching name. Add exact names only, such as the AWS Security Incident Response roles in your accounts, and protect them as the management module protects the break-glass roles."
  type        = list(string)
  default     = []
}

variable "auto_trigger_enabled" {
  description = "Start the Lockdown state machine on GuardDuty findings at or above auto_trigger_min_severity."
  type        = bool
  default     = true
}

variable "auto_trigger_min_severity" {
  description = "Minimum GuardDuty severity that starts an automatic Tier 1."
  type        = number
  default     = 7
}

variable "auto_max_tier" {
  description = "Highest tier an automatic (GuardDuty) execution may request. Tiers above 1 still wait for approval."
  type        = number
  default     = 1

  validation {
    condition     = contains([1, 2, 3], var.auto_max_tier)
    error_message = "Must be 1, 2 or 3."
  }
}

variable "approval_timeout_seconds" {
  description = "How long each approval gate waits before escalating."
  type        = number
  default     = 1800
}

variable "max_escalations" {
  description = "How many times an unanswered gate escalates before the execution stops."
  type        = number
  default     = 3
}

variable "case_provider" {
  description = "security-ir opens an AWS Security Incident Response case from this account; none skips it (open an AWS Support case by hand)."
  type        = string
  default     = "security-ir"

  validation {
    condition     = contains(["security-ir", "none"], var.case_provider)
    error_message = "Must be security-ir or none."
  }
}

variable "case_resolver" {
  description = "AWS (AWS responders work the case) or Self."
  type        = string
  default     = "AWS"

  validation {
    condition     = contains(["AWS", "Self"], var.case_resolver)
    error_message = "Must be AWS or Self."
  }
}

variable "case_watchers" {
  description = "People added as watchers to the Security Incident Response case."
  type = list(object({
    email     = string
    name      = optional(string)
    job_title = optional(string)
  }))
  default = []
}

variable "notification_emails" {
  description = "Emails subscribed to the main topic (approvals and summaries). Each address must confirm the subscription."
  type        = list(string)
  default     = []
}

variable "escalation_emails" {
  description = "Emails subscribed to the escalation topic (timeouts and break-glass role use)."
  type        = list(string)
  default     = []
}

variable "evidence_retention_days" {
  description = "Default S3 Object Lock retention for evidence."
  type        = number
  default     = 365
}

variable "evidence_object_lock_mode" {
  description = "GOVERNANCE lets privileged users shorten retention; COMPLIANCE does not, not even the root user."
  type        = string
  default     = "GOVERNANCE"

  validation {
    condition     = contains(["GOVERNANCE", "COMPLIANCE"], var.evidence_object_lock_mode)
    error_message = "Must be GOVERNANCE or COMPLIANCE."
  }
}

variable "delete_root_credentials" {
  description = "Tier 3 deletes root credentials of locked-down accounts through centralized root access. This cannot be undone by Unlock. Requires the same flag in the management module."
  type        = bool
  default     = false
}

variable "memory_capture_document" {
  description = "SSM document run on target instances before Tier 2 isolates them. Empty means capture memory by hand."
  type        = string
  default     = ""
}

variable "memory_capture_parameters" {
  description = "Parameters for the memory capture document."
  type        = map(list(string))
  default     = {}
}

variable "event_history_max" {
  description = "Maximum CloudTrail events exported per account and Region in Tier 1."
  type        = number
  default     = 1000
}

variable "log_retention_days" {
  description = "Retention for Lambda, Step Functions and API Gateway logs."
  type        = number
  default     = 365
}

variable "deletion_protection" {
  description = "Protect the state table from deletion."
  type        = bool
  default     = true
}

variable "lambda_runtime" {
  description = "Python runtime for the Lambda functions."
  type        = string
  default     = "python3.12"
}

variable "event_retry_max_age_seconds" {
  description = "How long EventBridge keeps retrying a trigger or an alert before sending it to the dead-letter queue."
  type        = number
  default     = 3600

  validation {
    condition     = var.event_retry_max_age_seconds >= 60 && var.event_retry_max_age_seconds <= 86400
    error_message = "Must be between 60 and 86400 seconds."
  }
}

variable "event_retry_attempts" {
  description = "Retries EventBridge makes for a trigger or an alert before sending it to the dead-letter queue."
  type        = number
  default     = 10

  validation {
    condition     = var.event_retry_attempts >= 0 && var.event_retry_attempts <= 185
    error_message = "Must be between 0 and 185."
  }
}

variable "tags" {
  description = "Tags added to every resource."
  type        = map(string)
  default     = {}
}
