"""Lambda entry points.

`handler` is invoked by the Lockdown and Unlock state machines with {"action": ..., ...}.
`approval_api` is the integration for the approval HTTP API.
"""
from __future__ import annotations

import json
from typing import Any, Callable, Dict

from . import approvals, common, normalize, tier1, tier2, tier3, unlock


def summarize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Publishes a stage summary to SNS and, when a case exists, as a Security Incident Response comment."""
    incident = common.Store().get_incident(event["incident_id"]) or {"incident_id": event["incident_id"]}
    results = event.get("results") or []
    if isinstance(results, dict):
        results = [results]
    lines = [f"Incident {incident['incident_id']}: {event['stage']} finished.", ""]
    for res in results:
        if not isinstance(res, dict):
            continue
        lines.append(f"- {res.get('name')}: {res.get('status')} {json.dumps(res.get('summary', {}), default=str)}")
        for err in (res.get("errors") or [])[:5]:
            if isinstance(err, dict):  # from a tier, or a state machine Catch ({Error, Cause})
                lines.append(f"    error at {err.get('where', 'state')}: {err.get('error') or err.get('Error')}")
    if event.get("note"):
        lines += ["", event["note"]]
    lines += ["", f"Evidence: s3://{common.env('EVIDENCE_BUCKET')}/{incident['incident_id']}/"]
    message = "\n".join(lines)
    common.publish(f"[break-glass] {event['stage']} done: {incident['incident_id']}", message)
    case_id = incident.get("case_id")
    if case_id and common.env("CASE_PROVIDER", "security-ir") == "security-ir":
        try:
            common.local_client("security-ir").create_case_comment(caseId=case_id, body=message[:12000])
        except Exception as exc:  # noqa: BLE001 - the SNS summary already went out
            common.LOG.warning("case comment failed: %s", common.error_code(exc))
    return {"published": True}


def _incident(event: Dict[str, Any]) -> Dict[str, Any]:
    """Always the stored incident: the payload only names it, so a crafted payload cannot add targets."""
    incident_id = event.get("incident_id") or (event.get("incident") or {}).get("incident_id")
    incident = common.Store().get_incident(str(incident_id)) if incident_id else None
    if not incident:
        raise ValueError(f"incident {incident_id} not found")
    return incident


def _approved(gate: str, action: Callable[[Dict[str, Any]], Any]) -> Callable[[Dict[str, Any]], Any]:
    def run(event: Dict[str, Any]) -> Any:
        incident_id = event.get("incident_id") or (event.get("incident") or {}).get("incident_id")
        name = gate.format(stage=event.get("stage", ""))
        approvals.require_approved(str(incident_id), name, str(event.get("execution_id", "")))
        return action(event)
    return run


def _one_account(event: Dict[str, Any]) -> Dict[str, Any]:
    """Tier 3 runs once per account (a Map state), so one Lambda run never handles the whole list."""
    incident = _incident(event)
    if event.get("account"):
        if event["account"] not in incident["accounts"]:
            raise ValueError("account is not part of the incident")
        incident["accounts"] = [event["account"]]
    return incident


ACTIONS: Dict[str, Callable[[Dict[str, Any]], Any]] = {
    "normalize": lambda e: normalize.normalize(e, common.Store()),
    "open_case": lambda e: tier1.open_case(_incident(e)),
    "check_logging": lambda e: tier1.check_logging(_incident(e)),
    "collect_evidence": lambda e: tier1.collect_evidence(_incident(e)),
    "credential_report": lambda e: tier1.credential_report(_incident(e)),
    "cost_report": lambda e: tier1.cost_report(_incident(e)),
    "protect_kms": lambda e: tier1.protect_kms(_incident(e)),
    "capture_memory": lambda e: tier2.capture_memory(_incident(e)),
    "tier2": _approved("tier2", lambda e: tier2.contain(_incident(e))),
    "tier3": _approved("tier3", lambda e: tier3.lockdown(_one_account(e))),
    "request_approval": approvals.request,
    "escalate": approvals.escalate,
    "summarize": summarize,
    "unlock_plan": lambda e: unlock.plan(e["incident_id"]),
    "unlock_stage": _approved("unlock-{stage}", lambda e: unlock.restore_stage(e["incident_id"], e["stage"])),
}


def handler(event: Dict[str, Any], _context: Any = None) -> Any:
    action = event.get("action")
    if action not in ACTIONS:
        raise ValueError(f"unknown action: {action}")
    common.LOG.info("action=%s incident=%s", action,
                    event.get("incident_id") or (event.get("incident") or {}).get("incident_id"))
    return ACTIONS[action](event)


def approval_api(event: Dict[str, Any], context: Any = None) -> Dict[str, Any]:
    return approvals.api_handler(event, context)
