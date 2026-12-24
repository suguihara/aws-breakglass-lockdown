variable "home_region" {
  description = "Region of the automation in the security account."
  type        = string
  default     = "us-east-1"
}

variable "secondary_region" {
  description = "Another Region in use, forwarded to the home Region."
  type        = string
  default     = "us-west-2"
}

variable "security_profile" {
  description = "AWS CLI profile for the security account."
  type        = string
  default     = "security"
}

variable "management_profile" {
  description = "AWS CLI profile for the management account."
  type        = string
  default     = "management"
}

variable "security_account_id" {
  description = "Security account ID."
  type        = string
}

variable "management_account_id" {
  description = "Management account ID."
  type        = string
}

variable "protected_account_ids" {
  description = "Accounts never contained, such as Log Archive."
  type        = list(string)
  default     = []
}

variable "breakglass_trusted_principal_arns" {
  description = "Principals allowed to assume the break-glass entry role (with MFA)."
  type        = list(string)
}

variable "notification_emails" {
  description = "Subscribers for approvals and summaries."
  type        = list(string)
  default     = []
}

variable "escalation_emails" {
  description = "Subscribers for escalations and break-glass use."
  type        = list(string)
  default     = []
}

variable "case_watchers" {
  description = "Watchers for the Security Incident Response case."
  type = list(object({
    email     = string
    name      = optional(string)
    job_title = optional(string)
  }))
  default = []
}
