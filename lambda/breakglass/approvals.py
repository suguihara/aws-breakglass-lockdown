"""Human approvals for the Step Functions gates.

A gate is a `waitForTaskToken` task: `request` stores the token and notifies approvers; approvers call
the IAM-authenticated HTTP API (`api_handler`), which records each distinct person and resumes the
execution once the required number is reached. A rejection fails the task.

Each gate item belongs to one execution: approvals given to an earlier or stopped execution never count
for a new one, and a rejection stays final for the execution it was given to.

People, not ARNs, are counted. Only IAM users and IAM Identity Center sessions (roles named
AWSReservedSSO_*, whose session name is the user name and cannot be chosen by the caller) may approve.
The same name reached through two permission sets, or as an IAM user, counts once.
"""
from __future__ import annotations

import base64
import json
import re
from typing import Any, Dict, List, Tuple

from botocore.exceptions import ClientError

from . import common

GATE_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789-")
USER_ARN = re.compile(r"^arn:[a-z-]+:iam::\d{12}:user/(?:.*/)?([^/]+)$")
SSO_ARN = re.compile(r"^arn:[a-z-]+:sts::\d{12}:assumed-role/AWSReservedSSO_[^/]+/([^/]+)$")
STALE_TOKEN = ("TaskTimedOut", "InvalidToken", "TaskDoesNotExist")
TARGET_LABELS = {
    "access_keys": lambda t: f"{t['account']} key {t['access_key_id']} ({t['user']})",
    "users": lambda t: f"{t['account']} user {t['user']}",
    "roles": lambda t: f"{t['account']} role {t['role']}",
    "instances": lambda t: f"{t['account']} {t['region']} {t['instance_id']}",
    "subnets": lambda t: f"{t['account']} {t['region']} {t['subnet_id']}",
    "buckets": lambda t: f"{t['account']} bucket {t['bucket']}",
}


class Rejected(Exception):
    """Raised to Step Functions (error name "Rejected") when a gate of this execution was rejected."""


class NotApproved(Exception):
    """Raised when a disruptive action is invoked without an approved gate for its execution."""


def person_of(caller_arn: str) -> str:
    """Maps a caller ARN to the person it stands for, or raises PermissionError."""
    for pattern in (SSO_ARN, USER_ARN):
        match = pattern.match(caller_arn)
        if match:
            return match.group(1).lower()
    raise PermissionError("approvals need an IAM Identity Center session or an IAM user, "
                          "not a role whose session name the caller can choose")


def _command(incident_id: str, gate: str, decision: str) -> str:
    api = common.env("APPROVAL_API_URL", "<approval-api-url>")
    extra = ' --comment "reason"' if decision == "reject" else ""
    return (f"python3 tools/approve.py --api {api} --incident {incident_id} --gate {gate} "
            f"--decision {decision}{extra}")


def _targets(incident: Dict[str, Any], limit: int = 25) -> List[str]:
    lines = []
    for kind, label in TARGET_LABELS.items():
        for item in (incident.get("targets") or {}).get(kind, []):
            lines.append(f"  - {label(item)}")
    if len(lines) > limit:
        lines = lines[:limit] + [f"  - ... and {len(lines) - limit} more (see the incident record)"]
    return lines or ["  - none listed (Tier 3 acts on the whole accounts)"]


def require_approved(incident_id: str, gate: str, execution_id: str) -> None:
    """Disruptive actions check the gate themselves, so invoking the Lambda directly does not skip it."""
    store = common.Store()
    item = store.table.get_item(Key=store.approval_key(incident_id, gate)).get("Item") or {}
    if not execution_id or item.get("status") != "approved" or item.get("execution") != execution_id:
        raise NotApproved(f"gate {gate} of incident {incident_id} is not approved for this execution")


def _set_status(store: common.Store, key: Dict[str, str], status: str) -> None:
    store.table.update_item(Key=key, UpdateExpression="SET #s = :v", ExpressionAttributeNames={"#s": "status"},
                            ExpressionAttributeValues={":v": status})


def request(event: Dict[str, Any]) -> Dict[str, Any]:
    store = common.Store()
    incident_id, gate, required = event["incident_id"], event["gate"], int(event["required"])
    execution = event.get("execution_id", "")
    key = store.approval_key(incident_id, gate)
    previous = store.table.get_item(Key=key).get("Item") or {}
    same_execution = bool(execution) and previous.get("execution") == execution
    if same_execution and previous.get("status") == "rejected":
        raise Rejected(f"gate {gate} was rejected by {previous.get('rejected_by')}: {previous.get('comment', '')}")
    # a re-request after an escalation keeps this execution's approvals; another execution starts from zero
    keep = same_execution and previous.get("status") in ("pending", "expired", "approved")
    approvers = list(previous.get("approvers", [])) if keep else []
    store.table.put_item(Item={
        **key, "task_token": event["task_token"], "required_approvals": required, "status": "pending",
        "execution": execution, "requested_at": common.iso(common.utcnow()), "approvers": approvers,
        "approver_arns": list(previous.get("approver_arns", [])) if keep else [],
        "attempts": int(previous.get("attempts", 0)) if keep else 0,
    })
    if approvers and len(approvers) >= required:  # approved while the previous token had already expired
        _set_status(store, key, "approved")
        common.local_client("stepfunctions").send_task_success(
            taskToken=event["task_token"], output=json.dumps({"gate": gate, "approvers": approvers}))
        return {"requested": False, "already_approved": True}

    incident = store.get_incident(incident_id) or {}
    message = "\n".join([
        f"Approval needed: gate '{gate}' for incident {incident_id}.",
        "",
        f"What runs after approval: {event.get('summary', gate)}",
        f"Accounts: {', '.join(incident.get('accounts', []))}",
        "Targets:",
        *_targets(incident),
        f"Requested by: {incident.get('requested_by', 'unknown')} (source: {incident.get('source')})",
        f"Description: {incident.get('description', '')}",
        f"Approvals required: {required}, from different people. Approvals so far: {len(approvers)}.",
        "",
        "Approve:",
        f"  {_command(incident_id, gate, 'approve')}",
        "Reject:",
        f"  {_command(incident_id, gate, 'reject')}",
        "",
        "Before approving Tier 2, make sure memory was captured if you need it: isolation cuts SSM access.",
    ])
    common.publish(f"[break-glass] approval needed: {gate} {incident_id}", message)
    return {"requested": True}


def escalate(event: Dict[str, Any]) -> Dict[str, Any]:
    """Called when a gate times out. Re-notifies on the escalation topic up to MAX_ESCALATIONS times."""
    store = common.Store()
    incident_id, gate = event["incident_id"], event["gate"]
    key = store.approval_key(incident_id, gate)
    current = store.table.get_item(Key=key).get("Item") or {}
    if current.get("status") == "rejected" and current.get("execution") == event.get("execution_id"):
        raise Rejected(f"gate {gate} was rejected by {current.get('rejected_by')}: {current.get('comment', '')}")
    item = store.table.update_item(Key=key, UpdateExpression="ADD attempts :one",
                                   ExpressionAttributeValues={":one": 1}, ReturnValues="ALL_NEW")["Attributes"]
    attempt = int(item["attempts"])
    limit = int(common.env("MAX_ESCALATIONS", "3"))
    if attempt <= limit:
        common.publish(f"[break-glass] ESCALATION {attempt}/{limit}: {gate} {incident_id}",
                       f"No decision on gate '{gate}' for incident {incident_id} within the time limit.\n"
                       f"Approvals so far: {len(item.get('approvers', []))} of {int(item['required_approvals'])}.\n"
                       f"A new approval request follows on the main topic.", escalation=True)
        return {"retry": True, "attempt": attempt}
    if item.get("status") == "pending":
        _set_status(store, key, "expired")
    common.publish(f"[break-glass] approval expired: {gate} {incident_id}",
                   f"Gate '{gate}' for incident {incident_id} expired after {limit} escalations. "
                   f"The execution stops here; start a new one to continue.", escalation=True)
    return {"retry": False, "attempt": attempt}


# ---------------------------------------------------------------- HTTP API (payload format 2.0, AWS_IAM auth)
def _response(status: int, body: Dict[str, Any]) -> Dict[str, Any]:
    return {"statusCode": status, "headers": {"content-type": "application/json"}, "body": json.dumps(body)}


def _parse(event: Dict[str, Any]) -> Tuple[str, str, Dict[str, Any]]:
    caller = (((event.get("requestContext") or {}).get("authorizer") or {}).get("iam") or {}).get("userArn")
    if not caller:
        raise PermissionError("request is not IAM-authenticated")
    person = person_of(caller)
    raw = event.get("body") or "{}"
    if event.get("isBase64Encoded"):
        raw = base64.b64decode(raw).decode()
    body = json.loads(raw)
    for field in ("incident_id", "gate", "decision"):
        if not isinstance(body.get(field), str) or not body[field]:
            raise ValueError(f"missing field: {field}")
    if body["decision"] not in ("approve", "reject"):
        raise ValueError("decision must be approve or reject")
    if not set(body["gate"]) <= GATE_CHARS:
        raise ValueError("invalid gate")
    body["comment"] = " ".join(str(body.get("comment", "")).split())[:500]
    return caller, person, body


def _reject(store: common.Store, sfn: Any, key: Dict[str, str], item: Dict[str, Any], caller: str,
            body: Dict[str, Any]) -> Dict[str, Any]:
    try:
        store.table.update_item(Key=key, UpdateExpression="SET #s = :r, rejected_by = :c, #m = :m",
                                ConditionExpression="#s = :p",
                                ExpressionAttributeNames={"#s": "status", "#m": "comment"},
                                ExpressionAttributeValues={":r": "rejected", ":c": caller, ":p": "pending",
                                                           ":m": body["comment"]})
    except ClientError as exc:
        if common.error_code(exc) == "ConditionalCheckFailedException":
            return _response(409, {"error": "gate is no longer pending"})
        raise
    try:
        sfn.send_task_failure(taskToken=item["task_token"], error="Rejected",
                              cause=f"{caller}: {body['comment'][:200]}")
    except ClientError as exc:
        # the waiting step timed out; the rejection is stored and the re-request fails with it
        if common.error_code(exc) not in STALE_TOKEN:
            raise
    common.publish(f"[break-glass] rejected: {body['gate']} {body['incident_id']}",
                   f"Gate '{body['gate']}' rejected by {caller}. Comment: {body['comment']}")
    return _response(200, {"status": "rejected"})


def api_handler(event: Dict[str, Any], _context: Any = None) -> Dict[str, Any]:
    try:
        caller, person, body = _parse(event)
    except PermissionError as exc:
        return _response(403, {"error": str(exc)})
    except (ValueError, json.JSONDecodeError) as exc:
        return _response(400, {"error": str(exc)})

    store = common.Store()
    sfn = common.local_client("stepfunctions")
    key = store.approval_key(body["incident_id"], body["gate"])
    item = store.table.get_item(Key=key).get("Item")
    if not item:
        return _response(404, {"error": "no approval request for this incident and gate"})
    if item.get("status") != "pending":
        return _response(409, {"error": f"gate is {item.get('status')}"})
    if body["decision"] == "reject":
        return _reject(store, sfn, key, item, caller, body)

    try:
        updated = store.table.update_item(
            Key=key,
            UpdateExpression=("SET approvers = list_append(approvers, :p), "
                              "approver_arns = list_append(approver_arns, :c)"),
            ConditionExpression="#s = :pending AND NOT contains(approvers, :person)",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={":p": [person], ":c": [caller], ":person": person, ":pending": "pending"},
            ReturnValues="ALL_NEW")["Attributes"]
    except ClientError as exc:
        if common.error_code(exc) == "ConditionalCheckFailedException":
            return _response(409, {"error": "already approved by this person, or gate no longer pending"})
        raise

    approvers, required = list(updated["approvers"]), int(updated["required_approvals"])
    if len(approvers) < required:
        common.publish(f"[break-glass] approval {len(approvers)}/{required}: {body['gate']} {body['incident_id']}",
                       f"{caller} approved gate '{body['gate']}'. Waiting for {required - len(approvers)} more.")
        return _response(202, {"status": "pending", "approvals": len(approvers), "required": required})

    try:
        store.table.update_item(Key=key, UpdateExpression="SET #s = :a", ConditionExpression="#s = :p",
                                ExpressionAttributeNames={"#s": "status"},
                                ExpressionAttributeValues={":a": "approved", ":p": "pending"})
    except ClientError as exc:
        if common.error_code(exc) == "ConditionalCheckFailedException":
            return _response(409, {"error": "gate already resolved"})
        raise
    try:
        sfn.send_task_success(taskToken=updated["task_token"],
                              output=json.dumps({"gate": body["gate"], "approvers": approvers}))
    except ClientError as exc:
        if common.error_code(exc) not in STALE_TOKEN:
            raise
        # the approvals stay: the re-request after the escalation sees them and continues by itself
        _set_status(store, key, "expired")
        return _response(202, {"status": "approved; the execution continues at its next request"})
    common.publish(f"[break-glass] approved: {body['gate']} {body['incident_id']}",
                   f"Gate '{body['gate']}' approved by: {', '.join(approvers)}. The execution continues.")
    return _response(200, {"status": "approved", "approvers": approvers})
