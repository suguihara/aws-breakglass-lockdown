# Lockdown and Unlock state machines (JSONPath ASL, built here so the gates share one definition).
locals {
  invoke      = "arn:${local.partition}:states:::lambda:invoke"
  invoke_wait = "arn:${local.partition}:states:::lambda:invoke.waitForTaskToken"
  fn          = aws_lambda_function.actions.arn

  lambda_retry = [{
    ErrorEquals     = ["Lambda.ServiceException", "Lambda.AWSLambdaException", "Lambda.SdkClientException", "Lambda.TooManyRequestsException"]
    IntervalSeconds = 2
    MaxAttempts     = 6
    BackoffRate     = 2
    JitterStrategy  = "FULL"
  }]

  # what a tier returns, without the per-target item list, to keep execution state small
  pick = {
    "name.$"    = "$.Payload.name"
    "status.$"  = "$.Payload.status"
    "summary.$" = "$.Payload.summary"
    "errors.$"  = "$.Payload.errors"
  }

  # Approval gate: wait for the task token -> on timeout escalate and ask again, up to max_escalations.
  # gate_key / summary_key are "gate" / "summary" for fixed text and "gate.$" / "summary.$" for paths.
  gate_defs = {
    lockdown = [
      { p = "Tier2", id = "$.incident.incident_id", gate_key = "gate", gate = "tier2", required = 1, summary_key = "summary",
      summary = "Tier 2: contain the incident targets (access keys, users, roles, instances, subnets, buckets).", next = "Tier2", rejected = "Rejected", expired = "ApprovalExpired" },
      { p = "Tier3", id = "$.incident.incident_id", gate_key = "gate", gate = "tier3", required = 2, summary_key = "summary",
      summary = "Tier 3: revoke every role session and move the accounts to the Quarantine OU.", next = "Tier3", rejected = "Rejected", expired = "ApprovalExpired" },
    ]
    unlock = [
      { p = "Unlock", id = "$.incident_id", gate_key = "gate", gate = "unlock", required = 2, summary_key = "summary.$",
      summary = "States.Format('Unlock: return access in these stages, each with its own approval: {}', States.JsonToString($.plan.stages))", next = "Stages", rejected = "Rejected", expired = "ApprovalExpired" },
    ]
    stage = [
      { p = "Stage", id = "$.incident_id", gate_key = "gate.$", gate = "States.Format('unlock-{}', $.stage)", required = 1, summary_key = "summary.$",
      summary = "States.Format('Unlock stage {}: restore the original configuration recorded for this stage.', $.stage)", next = "Restore", rejected = "StageRejected", expired = "StageExpired" },
    ]
  }

  gate_states = {
    for name, defs in local.gate_defs : name => merge([
      for g in defs : {
        "${g.p}Gate" = {
          Type     = "Task"
          Resource = local.invoke_wait
          Parameters = {
            FunctionName = local.fn
            Payload = {
              action           = "request_approval"
              "incident_id.$"  = g.id
              (g.gate_key)     = g.gate
              required         = g.required
              (g.summary_key)  = g.summary
              "task_token.$"   = "$$.Task.Token"
              "execution_id.$" = "$$.Execution.Id"
            }
          }
          TimeoutSeconds = var.approval_timeout_seconds
          ResultPath     = "$.approval"
          Retry          = local.lambda_retry
          Catch = [
            { ErrorEquals = ["States.Timeout"], ResultPath = "$.timeout", Next = "${g.p}Escalate" },
            { ErrorEquals = ["Rejected"], ResultPath = "$.rejection", Next = g.rejected },
          ]
          Next = g.next
        }
        "${g.p}Escalate" = {
          Type     = "Task"
          Resource = local.invoke
          Parameters = {
            FunctionName = local.fn
            Payload = {
              action           = "escalate"
              "incident_id.$"  = g.id
              (g.gate_key)     = g.gate
              "execution_id.$" = "$$.Execution.Id"
            }
          }
          ResultSelector = { "retry.$" = "$.Payload.retry" }
          ResultPath     = "$.escalation"
          Retry          = local.lambda_retry
          Catch          = [{ ErrorEquals = ["Rejected"], ResultPath = "$.rejection", Next = g.rejected }]
          Next           = "${g.p}AskAgain"
        }
        "${g.p}AskAgain" = {
          Type    = "Choice"
          Choices = [{ Variable = "$.escalation.retry", BooleanEquals = true, Next = "${g.p}Gate" }]
          Default = g.expired
        }
      }
    ]...)
  }

  summarize = {
    for s in [
      { name = "SummarizeTier1", id = "$.incident.incident_id", stage = "tier1", results = "$.results.tier1", next = "NeedTier2" },
      { name = "SummarizeTier2", id = "$.incident.incident_id", stage = "tier2", results = "$.results.tier2", next = "NeedTier3" },
      { name = "SummarizeTier3", id = "$.incident.incident_id", stage = "tier3", results = "$.results.tier3", next = "Done" },
      ] : s.name => {
      Type     = "Task"
      Resource = local.invoke
      Parameters = {
        FunctionName = local.fn
        Payload      = { action = "summarize", "incident_id.$" = s.id, stage = s.stage, "results.$" = s.results }
      }
      ResultPath = null
      Retry      = local.lambda_retry
      Catch      = [{ ErrorEquals = ["States.ALL"], ResultPath = "$.summary_error", Next = s.next }]
      Next       = s.next
    }
  }

  tier1_actions = ["open_case", "check_logging", "collect_evidence", "credential_report", "cost_report", "protect_kms"]

  lockdown_definition = {
    Comment = "Break-glass lockdown: Tier 1 runs on its own; Tier 2 needs one approval, Tier 3 two."
    StartAt = "Normalize"
    States = merge(local.gate_states.lockdown, local.summarize, {
      Normalize = {
        Type           = "Task"
        Resource       = local.invoke
        Parameters     = { FunctionName = local.fn, Payload = { action = "normalize", "input.$" = "$", "execution.$" = "$$.Execution.Id" } }
        ResultSelector = { "incident.$" = "$.Payload" }
        ResultPath     = "$"
        Retry          = local.lambda_retry
        Next           = "IsDuplicate"
      }
      IsDuplicate = {
        Type    = "Choice"
        Choices = [{ Variable = "$.incident.duplicate", BooleanEquals = true, Next = "Duplicate" }]
        Default = "SkipTier1"
      }
      Duplicate = { Type = "Succeed", Comment = "Finding already handled by another execution" }
      SkipTier1 = {
        Type    = "Choice"
        Choices = [{ Variable = "$.incident.skip_tier1", BooleanEquals = true, Next = "NeedTier2" }]
        Default = "Tier1"
      }
      Tier1 = {
        Type = "Parallel"
        Branches = [
          for a in local.tier1_actions : {
            StartAt = a
            States = {
              (a) = {
                Type           = "Task"
                Resource       = local.invoke
                Parameters     = { FunctionName = local.fn, Payload = { action = a, "incident.$" = "$.incident" } }
                ResultSelector = local.pick
                Retry          = local.lambda_retry
                Catch          = [{ ErrorEquals = ["States.ALL"], ResultPath = "$.error", Next = "${a}_failed" }]
                End            = true
              }
              "${a}_failed" = {
                Type       = "Pass"
                Parameters = { name = a, status = "error", summary = {}, "errors.$" = "States.Array($.error)" }
                End        = true
              }
            }
          }
        ]
        ResultPath = "$.results.tier1"
        Next       = "SummarizeTier1"
      }
      NeedTier2 = {
        Type    = "Choice"
        Choices = [{ Variable = "$.incident.requested_tier", NumericGreaterThanEquals = 2, Next = "CaptureMemory" }]
        Default = "Done"
      }
      CaptureMemory = {
        Type           = "Task"
        Resource       = local.invoke
        Parameters     = { FunctionName = local.fn, Payload = { action = "capture_memory", "incident.$" = "$.incident" } }
        ResultSelector = local.pick
        ResultPath     = "$.results.memory"
        Retry          = local.lambda_retry
        Catch          = [{ ErrorEquals = ["States.ALL"], ResultPath = "$.results.memory_error", Next = "Tier2Gate" }]
        Next           = "Tier2Gate"
      }
      Tier2 = {
        Type           = "Task"
        Resource       = local.invoke
        Parameters     = { FunctionName = local.fn, Payload = { action = "tier2", "incident_id.$" = "$.incident.incident_id", "execution_id.$" = "$$.Execution.Id" } }
        ResultSelector = local.pick
        ResultPath     = "$.results.tier2"
        Retry          = local.lambda_retry
        Catch          = [{ ErrorEquals = ["States.ALL"], ResultPath = "$.failure", Next = "Failed" }]
        Next           = "SummarizeTier2"
      }
      NeedTier3 = {
        Type    = "Choice"
        Choices = [{ Variable = "$.incident.requested_tier", NumericGreaterThanEquals = 3, Next = "Tier3Gate" }]
        Default = "Done"
      }
      Tier3 = {
        Type           = "Map"
        ItemsPath      = "$.incident.accounts"
        ItemSelector   = { "incident.$" = "$.incident", "account.$" = "$$.Map.Item.Value" }
        MaxConcurrency = 5
        ItemProcessor = {
          ProcessorConfig = { Mode = "INLINE" }
          StartAt         = "LockAccount"
          States = {
            LockAccount = {
              Type           = "Task"
              Resource       = local.invoke
              Parameters     = { FunctionName = local.fn, Payload = { action = "tier3", "incident_id.$" = "$.incident.incident_id", "account.$" = "$.account", "execution_id.$" = "$$.Execution.Id" } }
              ResultSelector = local.pick
              Retry          = local.lambda_retry
              Catch          = [{ ErrorEquals = ["States.ALL"], ResultPath = "$.error", Next = "LockFailed" }]
              End            = true
            }
            # one account failing must not stop the others
            LockFailed = {
              Type       = "Pass"
              Parameters = { "name.$" = "States.Format('tier3 {}', $.account)", status = "error", summary = {}, "errors.$" = "States.Array($.error)" }
              End        = true
            }
          }
        }
        ResultPath = "$.results.tier3"
        Catch      = [{ ErrorEquals = ["States.ALL"], ResultPath = "$.failure", Next = "Failed" }]
        Next       = "SummarizeTier3"
      }
      Rejected = {
        Type     = "Task"
        Resource = local.invoke
        Parameters = {
          FunctionName = local.fn
          Payload      = { action = "summarize", "incident_id.$" = "$.incident.incident_id", stage = "approval rejected", "note.$" = "$.rejection.Cause" }
        }
        ResultPath = null
        Retry      = local.lambda_retry
        Catch      = [{ ErrorEquals = ["States.ALL"], ResultPath = "$.summary_error", Next = "StoppedRejected" }]
        Next       = "StoppedRejected"
      }
      StoppedRejected = { Type = "Fail", Error = "Rejected", Cause = "An approver rejected the next tier" }
      ApprovalExpired = { Type = "Fail", Error = "ApprovalExpired", Cause = "No decision after the maximum number of escalations" }
      Failed = {
        Type     = "Task"
        Resource = local.invoke
        Parameters = {
          FunctionName = local.fn
          Payload      = { action = "summarize", "incident_id.$" = "$.incident.incident_id", stage = "execution failed", "note.$" = "States.JsonToString($.failure)" }
        }
        ResultPath = null
        Retry      = local.lambda_retry
        Catch      = [{ ErrorEquals = ["States.ALL"], ResultPath = "$.summary_error", Next = "StoppedFailed" }]
        Next       = "StoppedFailed"
      }
      StoppedFailed = { Type = "Fail", Error = "ContainmentFailed", Cause = "A tier failed; see the summary on the notification topic" }
      Done          = { Type = "Succeed" }
    })
  }

  unlock_definition = {
    Comment = "Break-glass unlock: two approvals to start, then one per stage (organization, network, iam)."
    StartAt = "Plan"
    States = merge(local.gate_states.unlock, {
      Plan = {
        Type           = "Task"
        Resource       = local.invoke
        Parameters     = { FunctionName = local.fn, Payload = { action = "unlock_plan", "incident_id.$" = "$.incident_id" } }
        ResultSelector = { "stages.$" = "$.Payload.stages", "manual_follow_up.$" = "$.Payload.manual_follow_up" }
        ResultPath     = "$.plan"
        Retry          = local.lambda_retry
        Next           = "HasStages"
      }
      HasStages = {
        Type    = "Choice"
        Choices = [{ Variable = "$.plan.stages[0]", IsPresent = true, Next = "UnlockGate" }]
        Default = "Report"
      }
      Stages = {
        Type           = "Map"
        ItemsPath      = "$.plan.stages"
        ItemSelector   = { "incident_id.$" = "$.incident_id", "stage.$" = "$$.Map.Item.Value" }
        MaxConcurrency = 1
        ItemProcessor = {
          ProcessorConfig = { Mode = "INLINE" }
          StartAt         = "StageGate"
          States = merge(local.gate_states.stage, {
            Restore = {
              Type           = "Task"
              Resource       = local.invoke
              Parameters     = { FunctionName = local.fn, Payload = { action = "unlock_stage", "incident_id.$" = "$.incident_id", "stage.$" = "$.stage", "execution_id.$" = "$$.Execution.Id" } }
              ResultSelector = local.pick
              ResultPath     = "$.result"
              Retry          = local.lambda_retry
              Next           = "SummarizeStage"
            }
            SummarizeStage = {
              Type     = "Task"
              Resource = local.invoke
              Parameters = {
                FunctionName = local.fn
                Payload      = { action = "summarize", "incident_id.$" = "$.incident_id", "stage.$" = "States.Format('unlock {}', $.stage)", "results.$" = "$.result" }
              }
              ResultPath = null
              Retry      = local.lambda_retry
              Catch      = [{ ErrorEquals = ["States.ALL"], ResultPath = "$.summary_error", Next = "StageDone" }]
              Next       = "StageDone"
            }
            StageDone     = { Type = "Succeed" }
            StageRejected = { Type = "Fail", Error = "Rejected", Cause = "An approver rejected this unlock stage" }
            StageExpired  = { Type = "Fail", Error = "ApprovalExpired", Cause = "No decision after the maximum number of escalations" }
          })
        }
        ResultPath = null
        Catch      = [{ ErrorEquals = ["States.ALL"], ResultPath = "$.failure", Next = "Stopped" }]
        Next       = "Report"
      }
      Report = {
        Type     = "Task"
        Resource = local.invoke
        Parameters = {
          FunctionName = local.fn
          Payload = {
            action          = "summarize"
            "incident_id.$" = "$.incident_id"
            stage           = "unlock"
            "note.$"        = "States.Format('Not undone by the automation; review by hand (rotate credentials, remove AWSRevokeOlderSessions when roles are clean): {}', States.JsonToString($.plan.manual_follow_up))"
          }
        }
        ResultPath = null
        Retry      = local.lambda_retry
        Next       = "Done"
      }
      Stopped = {
        Type     = "Task"
        Resource = local.invoke
        Parameters = {
          FunctionName = local.fn
          Payload      = { action = "summarize", "incident_id.$" = "$.incident_id", stage = "unlock stopped", "note.$" = "States.JsonToString($.failure)" }
        }
        ResultPath = null
        Retry      = local.lambda_retry
        Catch      = [{ ErrorEquals = ["States.ALL"], ResultPath = "$.summary_error", Next = "StoppedFail" }]
        Next       = "StoppedFail"
      }
      StoppedFail = { Type = "Fail", Error = "UnlockStopped", Cause = "A stage was rejected, expired or failed; earlier stages stay restored" }
      Rejected = {
        Type     = "Task"
        Resource = local.invoke
        Parameters = {
          FunctionName = local.fn
          Payload      = { action = "summarize", "incident_id.$" = "$.incident_id", stage = "unlock rejected", "note.$" = "$.rejection.Cause" }
        }
        ResultPath = null
        Retry      = local.lambda_retry
        Catch      = [{ ErrorEquals = ["States.ALL"], ResultPath = "$.summary_error", Next = "StoppedRejected" }]
        Next       = "StoppedRejected"
      }
      StoppedRejected = { Type = "Fail", Error = "Rejected", Cause = "An approver rejected the unlock" }
      ApprovalExpired = { Type = "Fail", Error = "ApprovalExpired", Cause = "No decision after the maximum number of escalations" }
      Done            = { Type = "Succeed" }
    })
  }
}

data "aws_iam_policy_document" "sfn_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["states.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role" "sfn" {
  name               = "${local.prefix}-state-machines"
  assume_role_policy = data.aws_iam_policy_document.sfn_trust.json
  tags               = local.tags
}

data "aws_iam_policy_document" "sfn" {
  statement {
    sid       = "InvokeActions"
    actions   = ["lambda:InvokeFunction"]
    resources = [aws_lambda_function.actions.arn, "${aws_lambda_function.actions.arn}:*"]
  }

  statement {
    sid = "LogDelivery"
    actions = [
      "logs:CreateLogDelivery", "logs:GetLogDelivery", "logs:UpdateLogDelivery", "logs:DeleteLogDelivery",
      "logs:ListLogDeliveries", "logs:PutResourcePolicy", "logs:DescribeResourcePolicies", "logs:DescribeLogGroups",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "sfn" {
  name   = "breakglass-state-machines"
  role   = aws_iam_role.sfn.id
  policy = data.aws_iam_policy_document.sfn.json
}

resource "aws_cloudwatch_log_group" "sfn" {
  for_each          = toset(["lockdown", "unlock"])
  name              = "/aws/vendedlogs/states/${local.prefix}-${each.key}"
  retention_in_days = var.log_retention_days
  tags              = local.tags
}

resource "aws_sfn_state_machine" "lockdown" {
  name       = "${local.prefix}-lockdown"
  role_arn   = aws_iam_role.sfn.arn
  definition = jsonencode(local.lockdown_definition)

  logging_configuration {
    log_destination        = "${aws_cloudwatch_log_group.sfn["lockdown"].arn}:*"
    include_execution_data = false
    level                  = "ERROR"
  }

  depends_on = [aws_iam_role_policy.sfn]
  tags       = local.tags
}

resource "aws_sfn_state_machine" "unlock" {
  name       = "${local.prefix}-unlock"
  role_arn   = aws_iam_role.sfn.arn
  definition = jsonencode(local.unlock_definition)

  logging_configuration {
    log_destination        = "${aws_cloudwatch_log_group.sfn["unlock"].arn}:*"
    include_execution_data = false
    level                  = "ERROR"
  }

  depends_on = [aws_iam_role_policy.sfn]
  tags       = local.tags
}
