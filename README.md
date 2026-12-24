# AWS account break-glass and lockdown

[Português (Brasil)](README.pt-BR.md)

A reference architecture for automating the first-day response to a suspected security event in AWS. One trigger preserves evidence, opens a case with AWS and contains the affected accounts in three tiers, from diagnosis to a full account lockdown, with human approval before anything disruptive.

It turns the guidance in the AWS Security Blog post [What to do when you suspect a security event in your AWS account](https://aws.amazon.com/blogs/security/what-to-do-when-you-suspect-a-security-event-in-your-aws-account/) (Derek Ramirez and Rovan Omar, December 16, 2026) into a design you can build. This repository holds the design, the diagrams and a [Terraform implementation](terraform/README.md) with the Lambda code and tests.

> **Disclaimer.** This is an independent community project. It is not affiliated with, reviewed or endorsed by Amazon Web Services. Test everything in a non-production account before relying on it, and keep AWS Support or AWS Security Incident Response as your first call during a real incident.

## Contents

- [Design principles](#design-principles)
- [Reference architecture](#reference-architecture)
- [Tiered execution flow](#tiered-execution-flow)
- [Rollback flow](#rollback-flow)
- [Prerequisites](#prerequisites)
- [Break-glass identity, approvals and out-of-band channel](#break-glass-identity-approvals-and-out-of-band-channel)
- [Limits and manual steps](#limits-and-manual-steps)
- [Implementation](#implementation)
- [Diagrams and tooling](#diagrams-and-tooling)
- [License](#license)

## Design principles

Every automatic action must be reversible, and nothing changes before the evidence is saved.

- **Reversible first:** deactivate rather than delete, deny rather than remove, isolate rather than terminate.
- **Evidence before change:** snapshots, logs, policies and each resource's configuration are captured before containment.
- **Approval in proportion to impact:** Tier 1 runs by itself, Tier 2 needs one approval and Tier 3 needs two.
- **Recorded state:** every action stores the original value, and a rollback state machine uses that record.
- **Independent of the affected environment:** orchestration lives in the security account, the break-glass identity does not depend on the corporate IdP, and the response runs on a separate channel.
- **Tested before it is needed:** runbooks validated in a non-production account, plus regular tabletop exercises and game days.

## Reference architecture

![Reference architecture](diagrams/en/png/01-architecture.png)

Orchestration lives in the security account and acts on the other accounts through roles created before any incident; nothing depends on the affected accounts to work.

| Account | Components | Role in the break-glass |
| --- | --- | --- |
| Security (delegated admin) | GuardDuty, Security Hub CSPM, EventBridge, Step Functions Lockdown and Unlock, Lambda, DynamoDB, S3 evidence bucket with Object Lock, SNS notifications and an IAM-signed approval API, CloudTrail Lake or Athena, Cost Explorer | Detects, orchestrates, collects approvals, records state and keeps evidence |
| Management | Organizations (OUs, SCPs, centralized root access) and `OrgQuarantineRole` | Runs Tier 3: moves the account to the Quarantine OU and applies SCPs |
| Log Archive | Organization trail, VPC Flow Logs, AWS Config | Keeps logs from every account out of the attacker's reach |
| Workload (Prod and Dev) | `BreakGlassContainmentRole` and `BreakGlass-IR`, created by a StackSet | Receives Tier 1 and Tier 2 containment on EC2, IAM, S3, KMS and network |
| Quarantine OU | SCP that denies everything except `BreakGlass-IR`, the containment role and the Security Incident Response roles you add by exact name | Isolates the affected account in Tier 3 |

The numbers in the diagram follow the flow: 1 and 2 are the triggers (automatic and manual), 3 is approval, 4 is execution, 5 is the case with AWS, 6 is containment in the workload accounts and 7 is quarantine through the management account.

## Tiered execution flow

![Tiered execution flow](diagrams/en/png/02-tiered-flow.png)

Each tier starts only after its own approval. Tier 1 always runs without approval because it does not interrupt any workload.

| Tier | Goal | Approval | Main actions |
| --- | --- | --- | --- |
| 1 | Preserve and diagnose | None; runs on trigger | Security Incident Response case, logging checks, evidence, credential report, Cost Explorer, KMS |
| 2 | Contain specific targets | 1 approver | Memory capture, keys deactivated plus deny-all, sessions revoked, instances isolated by security group, network ACL, S3 Block Public Access |
| 3 | Account lockdown | 2 approvers from different teams | Revocation of every role session, optional removal of root credentials, Quarantine OU with a deny SCP |

A high-severity finding starts only Tier 1. A responder using the break-glass role can request the tier they need. The manual steps (root password, IdP, secrets and communication) run in parallel from the start.

Example quarantine SCP:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "QuarantineDenyAll",
    "Effect": "Deny",
    "Action": "*",
    "Resource": "*",
    "Condition": {
      "ArnNotLike": {
        "aws:PrincipalArn": [
          "arn:aws:iam::*:role/breakglass/BreakGlass-IR",
          "arn:aws:iam::*:role/breakglass/BreakGlassContainmentRole"
        ]
      },
      "Null": { "aws:AssumedRoot": "true" }
    }
  }]
}
```

The `Null` condition keeps root sessions opened through centralized root access (`sts:AssumeRoot`) working, so root credentials can still be removed from a quarantined account. The exempt roles live on their own IAM path, and a second SCP stops anyone but the StackSet from changing them, so an attacker can neither edit their trust nor create a look-alike that the exception lets through. To let the AWS Security Incident Response roles through as well, add their exact names from your accounts, not a wildcard.

## Rollback flow

![Rollback flow](diagrams/en/png/03-rollback-flow.png)

Rollback also needs two approvals and returns access in five stages, with approval between stages, only after the preconditions are confirmed.

The Terraform implementation automates the OU, network and IAM stages, each after its own approval; rebuilding, new credentials and deleting old keys stay with your team.

The preconditions are: root cause and entry point known, backdoors removed, a period with no activity from the attacker's identities and IP addresses, and no new findings in GuardDuty or IAM Access Analyzer. Old keys are never re-enabled: access returns with new credentials, and the old keys are deleted only after the evidence is preserved.

## Prerequisites

Items 1 to 11 come from the basics listed in the AWS post; items 12 to 14 are what this automation needs.

| # | Service or setting | Why | Where |
| --- | --- | --- | --- |
| 1 | AWS Organizations with all features | Quarantine OU, SCPs, delegated admin | Management |
| 2 | Multi-Region CloudTrail organization trail | Evidence, and searches for StopLogging, AssumeRole, GetSecretValue | Writes to Log Archive |
| 3 | S3 data events on sensitive buckets | Knowing which data was read; off by default | Organization trail |
| 4 | VPC Flow Logs on every VPC | Tracing the attacker's traffic | Writes to Log Archive |
| 5 | GuardDuty in every account and Region, with opt-in protection plans | Detection and the Tier 1 trigger | Admin in the security account |
| 6 | Security Hub CSPM in every account and Region | Aggregated findings and exposure findings | Admin in the security account |
| 7 | AWS Security Incident Response, 2+ contacts and containment roles | Case with AWS and containment by AWS responders | Security account |
| 8 | Centralized root access | Removing root credentials from member accounts | Management |
| 9 | AWS Budgets and Cost Anomaly Detection | Unexpected spend (EC2, Bedrock) | Every account |
| 10 | AWS Backup with Vault Lock and restore testing | A clean recovery point | Accounts with critical data |
| 11 | Amazon Bedrock model invocation logging | Prompts and responses if access is abused; off by default | Accounts that use Bedrock |
| 12 | Containment and break-glass roles through a StackSet | Lets the orchestration act in each account | Every member account |
| 13 | AWS Config | Records configuration before each change | Every account |
| 14 | CloudTrail Lake or Athena | Fast queries during the incident | Security account |

Opening a case through the AWS Support API needs a Business support plan or higher. The AWS Security Incident Response API has no such requirement.

## Break-glass identity, approvals and out-of-band channel

The break-glass identity has to work exactly when SSO and the corporate IdP are under suspicion.

- **`BreakGlass-IR` role in every account:** can be assumed only from the security account, with MFA, and is excluded from the quarantine SCP through `aws:PrincipalArn`.
- **First access without the IdP:** one emergency IAM user in the security account, with a hardware MFA device and credentials kept in a physical or dual-custody vault. It is the only exception to the SCP that blocks new IAM users.
- **Alarm on every use:** an EventBridge rule on `AssumeRole` of the break-glass role pages the on-call team immediately. `AssumeRole` is a read-only CloudTrail event, so the rule must receive read-only management events. Add a sign-in alarm for the emergency user too.
- **Approvals:** Step Functions pauses with `waitForTaskToken` and publishes the request to SNS (email, or Slack and Microsoft Teams through Amazon Q Developer in chat applications). Approvers answer with an IAM-signed request, and each distinct identity counts once. Tier 2 needs one approver; Tier 3 needs two, ideally from different teams. With no answer in time, the request escalates and never moves on by itself.
- **Out-of-band channel:** a war room and chat that do not depend on corporate email or SSO, agreed before any incident.

Decisions to make before first use, as the AWS post recommends:

- [ ] Who approves isolating a production system at 2:00 AM?
- [ ] Is the priority preserving evidence or stopping the attacker fastest?
- [ ] How will secrets be rotated across applications?
- [ ] Who briefs leadership, customers and regulators, and by when?

## Limits and manual steps

Lockdown reduces damage; it does not replace the investigation or the business decisions.

- **Quarantine SCP:** does not apply to the management account or to service-linked roles, and does not stop EC2 instances or Lambda functions that are already running. That is why Tier 2 isolates the network with a network ACL.
- **Credentials already issued:** temporary credentials last up to 36 hours, and short-term Amazon Bedrock API keys cannot be revoked one by one. Revoking a role's sessions also signs out its legitimate users.
- **Security groups:** changing a rule does not cut connections that are already tracked; a network ACL does, but it affects the whole subnet and does not block traffic inside it.
- **EBS snapshots:** do not capture memory. Memory capture has to happen before the instance is stopped or isolated.
- **Root password:** there is no API to change it; it is a manual step.
- **External IdP:** disabling the user and resetting credentials in Okta or Microsoft Entra ID happens there, or through a separate integration with their API.
- **Secret rotation, root cause and communication:** stay with your team, even with the AWS Security Incident Response containment roles deployed.
- **Closing the incident:** only after a period with no activity from the attacker's identities and IPs and no new findings, with detections kept on afterward.

## Implementation

The [`terraform/`](terraform/README.md) folder deploys this design: a security module (state machines, Lambda, approval API, state, evidence and alarms), a management module (Quarantine OU, SCP, quarantine role and the member-account roles through a StackSet) and a per-Region forwarder. The Lambda code is in [`lambda/`](lambda/breakglass) with tests in [`tests/`](tests), and sample requests are in [`examples/requests/`](examples/requests). Containment calls AWS APIs directly and records every original value, so the Unlock state machine can restore it.

The code passes its unit tests but has not been run against a real organization by the authors yet. Review it and test it in a non-production organization first.

## Diagrams and tooling

| Path | What it is |
| --- | --- |
| `diagrams/en/breakglass-lockdown-aws.drawio` | Editable diagrams in English (3 pages), open with [draw.io](https://www.drawio.com/) |
| `diagrams/pt-BR/breakglass-lockdown-aws.drawio` | The same diagrams in Brazilian Portuguese |
| `diagrams/*/png/` | PNG exports of each page |
| `tools/gen_drawio.py` | Generates the `.drawio` files from code; labels are translated through `tools/i18n_en.json` |
| `tools/build.sh` | Regenerates the `.drawio` files and PNGs for both languages with headless Chrome |

To edit a diagram, either open the `.drawio` file in draw.io and export the PNGs from there, or change `tools/gen_drawio.py` and run `tools/build.sh`. Running the script overwrites manual edits to the `.drawio` files.

## Planned

- [x] Infrastructure as code: Step Functions state machines, Lambda functions, StackSets roles and SCPs
- [ ] A test plan and a run against a non-production organization
- [ ] Example memory capture document
- [ ] Integration with external identity providers (Okta, Microsoft Entra ID)

Contributions and issues are welcome.

## License

The documentation and diagrams are licensed under [CC BY 4.0](LICENSE-docs). The code in `lambda/`, `terraform/`, `tests/` and `tools/` is licensed under the [MIT License](LICENSE). AWS service icons in the diagrams come from the AWS Architecture Icons set as shipped with draw.io and remain subject to AWS's terms.
