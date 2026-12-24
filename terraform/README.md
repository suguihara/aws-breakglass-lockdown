# Terraform implementation

**Language:** English (reference version) · [Português (Brasil)](README.pt-BR.md) · [Español](README.es.md)

English is the reference version. The Portuguese and Spanish files are translations of it; if they differ, the English text wins.

This folder deploys the break-glass and lockdown automation described in the [main README](../README.md). Read the [limits](#limits) before you deploy it, and test it in a non-production organization first.

> **Status:** unit tests (Python with moto, Terraform with mocked providers) pass, but the code has not been run against a real AWS organization by the authors. Treat it as a starting point you review and test, not a finished product.

## Contents

- [What gets deployed](#what-gets-deployed)
- [Before you deploy](#before-you-deploy)
- [Deploy](#deploy)
- [Run it](#run-it)
- [Approvals](#approvals)
- [Unlock](#unlock)
- [What each tier changes](#what-each-tier-changes)
- [Limits](#limits)
- [Tests](#tests)

## What gets deployed

| Module | Account | Resources |
| --- | --- | --- |
| [`modules/security`](modules/security) | Security (incident response) | Lockdown and Unlock state machines, actions and approval Lambdas, IAM-authenticated approval API, DynamoDB state table, S3 evidence bucket with Object Lock, KMS key, SNS topics, GuardDuty trigger, break-glass entry role with a use alarm, operator and approver policies, self-monitoring alarms and an EventBridge dead-letter queue |
| [`modules/management`](modules/management) | Management | Quarantine OU and SCP, an SCP that protects the break-glass roles across the organization, `BreakGlassOrgQuarantineRole`, a service-managed StackSet that creates `BreakGlassContainmentRole` and `BreakGlass-IR` on the `/breakglass/` path in member accounts |
| [`modules/alarm_region`](modules/alarm_region) | Security, once per extra Region | Forwards GuardDuty findings and break-glass role use to the home Region, with retries and a dead-letter queue (alarm optional through `alarm_topic_arn`) |
| [`examples/complete`](examples/complete) | Both | The three modules wired together |

The Lambda code is in [`../lambda/breakglass`](../lambda/breakglass) and is packaged by Terraform. Containment calls AWS APIs directly; the AWS `AWSSupport-Contain*` runbooks are not used, so every original value is recorded in one place and the Unlock state machine can restore it.

## Before you deploy

These must be in place first:

1. **AWS Organizations with all features**, and Terraform credentials for the management account and for the security account.
2. **GuardDuty** with the security account as delegated administrator, in every Region you use. Without it, only manual requests start the automation.
3. **A CloudTrail trail in the security account that logs read-only management events** (ReadWriteType `All`). `AssumeRole` is a read-only event; without it the break-glass use alarm never fires. An organization trail covers this.
4. **Trusted access for CloudFormation StackSets** in Organizations, so the service-managed StackSet can deploy the member roles.
5. **AWS Security Incident Response** (optional). With `case_provider = "security-ir"`, Tier 1 opens a case in the security account. Without a subscription, set `case_provider = "none"` and open an AWS Support case by hand.
6. **Centralized root access** (only if you turn on `delete_root_credentials`): trusted access for IAM in Organizations, then either set `manage_centralized_root_access = true` or enable it elsewhere.
7. **An emergency principal** for `breakglass_trusted_principal_arns`: for example an IAM user in the security account with a hardware MFA device, outside the corporate identity provider.

Decide who are the operators (start executions) and approvers (answer gates). Approvers must be IAM Identity Center users or IAM users: the API refuses other roles, because their callers choose their own session names.

The management module attaches a protection SCP to the organization root by default (`protect_breakglass_roles`). It denies changes to roles on `/breakglass/` to everyone except the StackSet execution roles (`stacksets-exec-*`). Check it does not conflict with how you manage IAM, or point `protect_target_ids` at specific OUs.

## Deploy

```bash
cd terraform/examples/complete
cp terraform.tfvars.example terraform.tfvars   # edit the account IDs, principals and emails
terraform init
terraform apply -target=module.security        # the member roles trust roles created here
terraform apply
```

After the apply:

- Confirm the SNS email subscriptions (each address gets a confirmation email).
- Subscribe the on-call team to the escalation topic. Besides timeouts and break-glass role use, it receives the self-monitoring alerts: Lockdown or Unlock executions that fail, time out or are aborted, errors in either Lambda or in the approval API, and any trigger or alert EventBridge could not deliver, which waits in the dead-letter queue (`events_dlq_url`).
- Attach `operator_policy_arn` and `approver_policy_arn` to the right people, for example through IAM Identity Center permission sets in the security account.
- Check the StackSet instances finished in every target account (CloudFormation console, StackSets).
- Run a Tier 1 against a test account, then a Tier 2 against a disposable instance and user, then an Unlock.

Variables that change behavior the most:

| Variable | Default | Effect |
| --- | --- | --- |
| `auto_max_tier` | `1` | Highest tier a GuardDuty finding can request. Above 1 still waits for approval. |
| `auto_trigger_min_severity` | `7` | GuardDuty severity that starts Tier 1 |
| `approval_timeout_seconds` / `max_escalations` | `1800` / `3` | How long each gate waits and how many times it escalates before stopping |
| `protected_account_ids` | `[]` | Accounts never contained; management and security are always protected |
| `exempt_role_patterns` / `scp_exempt_role_patterns` | `[]` | Extra roles Tier 3 leaves alone and the quarantine SCP lets through. Use exact names, such as the AWS Security Incident Response roles in your accounts, and add them to `protected_role_arn_patterns`. |
| `event_retry_max_age_seconds` / `event_retry_attempts` | `3600` / `10` | How long and how many times EventBridge retries a trigger or an alert before sending it to the dead-letter queue |
| `protect_breakglass_roles` | `true` | Organization SCP that stops anyone but the StackSet from changing the break-glass roles |
| `delete_root_credentials` | `false` | Tier 3 deletes member root credentials. Unlock cannot undo it. Set it in both modules. |
| `memory_capture_document` | `""` | SSM document run on instances before isolation; empty means capture memory by hand |
| `evidence_object_lock_mode` | `GOVERNANCE` | `COMPLIANCE` makes evidence undeletable until retention ends, even for root |

## Run it

A GuardDuty finding at or above the severity threshold starts Tier 1 by itself. To start by hand, use the operator policy and one of the [example requests](../examples/requests):

```bash
aws stepfunctions start-execution \
  --state-machine-arn "$(terraform output -raw lockdown_state_machine_arn)" \
  --input file://../../../examples/requests/tier2-contain.json
```

A request names the accounts, Regions, tier and targets:

| Field | Meaning |
| --- | --- |
| `accounts` | 12-digit account IDs in scope |
| `regions` | Regions Tier 1 checks; defaults to `default_regions` |
| `requested_tier` | 1, 2 or 3 |
| `start_time` | First sign of the event; defaults to 24 hours ago |
| `targets` | `access_keys`, `users`, `roles`, `instances`, `subnets`, `buckets`, each item with its `account` |
| `incident_id` | Continue an existing incident (for example, escalate to Tier 3) and skip Tier 1 |

Summaries of every tier go to the notification topic and, when a case exists, to the Security Incident Response case. Evidence goes to `s3://<evidence bucket>/<incident id>/`.

## Approvals

Each gate publishes a request to the notification topic with the commands to answer it. Approvers answer with their own AWS credentials:

```bash
python3 tools/approve.py --api "$(terraform output -raw approval_api_url)" \
  --incident inc-20261223-101500-a1b2 --gate tier2 --decision approve
```

| Gate | Approvals | Then |
| --- | --- | --- |
| `tier2` | 1 | Tier 2 containment |
| `tier3` | 2, from distinct identities | Tier 3 lockdown |
| `unlock` | 2, from distinct identities | Unlock starts |
| `unlock-organization`, `unlock-network`, `unlock-iam` | 1 each | That stage is restored |

The API accepts only SigV4-signed requests, and only from IAM users and IAM Identity Center sessions. It counts people, not ARNs: the user name of an IAM user and the session name of an Identity Center session (the user name, which the caller cannot choose) are compared case-insensitively, so one person with two permission sets, or with an IAM user of the same name, counts once.

Approvals belong to the execution that asked for them: approvals given to a stopped execution never count for a new one. A rejection stops the execution, including one given while the gate was escalating. With no answer in time, the gate escalates to the escalation topic and asks again, up to `max_escalations` times, and then stops; it never moves on by itself. Run one execution per incident at a time.

The Lambda checks the approval itself before Tier 2, Tier 3 and every Unlock stage, so invoking it outside Step Functions does not skip a gate. The requester of an execution is not excluded from approving it; enforce that by process.

## Unlock

```bash
aws stepfunctions start-execution \
  --state-machine-arn "$(terraform output -raw unlock_state_machine_arn)" \
  --input '{"incident_id": "inc-20261223-101500-a1b2"}'
```

Unlock needs two approvals to start and one per stage, in this order: **organization** (account back to its original OU), **network** (security groups, network ACLs, S3 Block Public Access), **iam** (the `BreakGlassDenyAll` policies are deleted; nothing stored in the table is written back to IAM). Each stage restores each target once, from the value recorded before the incident first changed it, and a retried stage treats resources that are already gone as restored.

These are never undone by the automation, and the final summary lists them: deactivated access keys, revoked sessions (the `AWSRevokeOlderSessions` policies stay until you remove them), KMS keys re-enabled in Tier 1 and deleted root credentials. Issue new credentials instead of re-enabling old ones.

## What each tier changes

| Tier | Change | Recorded for Unlock |
| --- | --- | --- |
| 1 | Case, logging check, evidence and snapshots, credential report, cost by Region and service, KMS keys scheduled for deletion are restored | KMS changes are reported only |
| 2 | Access keys deactivated; `BreakGlassDenyAll` inline policy on users; `AWSRevokeOlderSessions` on roles; instances moved to a security group with no rules; subnets moved to an empty network ACL; S3 Block Public Access on buckets | Security groups, network ACL associations, Block Public Access settings and deny-all policies are restored; keys and sessions are reported |
| 3 | Account moved to the Quarantine OU first; then sessions revoked on every role except service-linked, AWS-reserved, the break-glass roles on their path and exempt roles; optional root credential deletion | OU is restored; sessions and root credentials are reported |

## Limits

- **Running workloads:** the quarantine SCP does not stop instances or functions that are already running, and does not apply to the management account or to service-linked roles. Use Tier 2 network isolation for running instances.
- **Security groups and tracked connections:** replacing a security group does not cut connections that are already tracked; the network ACL does, but it affects the whole subnet.
- **Memory:** isolation can cut the SSM agent's path. Capture memory before approving Tier 2, or set `memory_capture_document`.
- **Large accounts:** each Lambda run has 15 minutes. Tier 3 runs one account per run (up to 5 in parallel) and quarantines the account before revoking sessions, so a timeout still leaves it quarantined; an account with thousands of roles may need the revocation split further.
- **Re-runs and overlapping incidents:** escalating an incident runs Tier 2 again (and asks for its approval again); targets already contained by the incident are skipped. Instances and subnets already isolated by another incident are skipped too, and stay contained until that incident is unlocked.
- **The security account is the trust root:** anyone there who can invoke the actions Lambda, write to the state table or call `states:SendTaskSuccess` can weaken the controls. Keep those permissions to the automation's own roles.
- **Lambda evidence size:** the CloudTrail event history export stops at `event_history_max` events per account and Region. Use CloudTrail Lake or Athena for the full history.
- **Regions:** GuardDuty findings and break-glass role use outside the home Region reach it only through `alarm_region`. EventBridge rules forwarding read-only events between Regions were not tested.
- **SCP exception names:** check the role names AWS Security Incident Response creates in your accounts and adjust `scp_exempt_role_patterns` and `exempt_role_patterns`.
- **External identity providers, the root password and secret rotation** stay manual.

## Tests

```bash
python3 -m venv .venv && .venv/bin/pip install -r tests/requirements.txt
.venv/bin/ruff check .                       # lint (rules in ruff.toml)
.venv/bin/pytest tests                       # Lambda code against moto
terraform fmt -check -recursive terraform
cd terraform/modules/security && terraform init -backend=false && terraform test
cd ../management && terraform init -backend=false && terraform test
```

The Terraform tests use mocked providers, so they need no AWS credentials. They check wiring and defaults, not AWS behavior.

The [CI workflow](../.github/workflows/ci.yml) runs all of the above on every push and pull request, with Python 3.12 (the Lambda runtime): lint, unit tests, `terraform fmt`, `validate` on every module and the example, and `terraform test`. It also regenerates the three `.drawio` files and fails if they differ from the committed ones. It needs no AWS credentials and asks only for read access to the repository; actions are pinned to a commit and Dependabot proposes updates once a month.
