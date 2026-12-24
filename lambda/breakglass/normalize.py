"""Turns a GuardDuty finding or a manual request into an incident record."""
from __future__ import annotations

import datetime as dt
import re
import secrets
from typing import Any, Dict, List

from . import common

ACCOUNT_RE = re.compile(r"^\d{12}$")
VALUE_RE = re.compile(r"^[A-Za-z0-9._:/@+=,-]{1,256}$")  # IAM names, resource IDs, Regions, bucket names
TARGET_KEYS = ("access_keys", "users", "roles", "instances", "subnets", "buckets")
TARGET_FIELDS = {
    "access_keys": ("account", "user", "access_key_id"),
    "users": ("account", "user"),
    "roles": ("account", "role"),
    "instances": ("account", "region", "instance_id"),
    "subnets": ("account", "region", "subnet_id"),
    "buckets": ("account", "bucket"),
}


def clean_text(value: Any, limit: int) -> str:
    """Free text goes into approval messages: one line, printable, bounded."""
    text = " ".join(str(value or "").split())
    return "".join(ch for ch in text if ch.isprintable())[:limit]


def validate(incident: Dict[str, Any]) -> None:
    accounts = incident["accounts"]
    if not accounts or not all(ACCOUNT_RE.match(str(a)) for a in accounts):
        raise ValueError("accounts must be a non-empty list of 12-digit account IDs")
    for region in incident.get("regions", []):
        if not re.match(r"^[a-z]{2}(-[a-z]+)+-\d$", str(region)):
            raise ValueError(f"invalid Region: {region}")
    for ip in incident.get("threat_ips", []):
        if not re.match(r"^[0-9a-fA-F:.]{2,45}$", str(ip)):
            raise ValueError(f"invalid IP address: {ip}")
    for key in TARGET_KEYS:
        for item in incident["targets"].get(key, []):
            fields = TARGET_FIELDS[key]
            if not isinstance(item, dict) or set(item) != set(fields):
                raise ValueError(f"each item in {key} needs exactly: {', '.join(fields)}")
            if not all(isinstance(v, str) and VALUE_RE.match(v) for v in item.values()):
                raise ValueError(f"invalid value in {key}: {item}")
            if item["account"] not in accounts:
                raise ValueError(f"target in {key} is in account {item['account']}, which is not in accounts")


def new_incident_id() -> str:
    return f"inc-{common.utcnow().strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(2)}"


def _collect_ips(node: Any, found: List[str]) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            if key in ("ipAddressV4", "ipAddressV6") and isinstance(value, str) and value not in found:
                found.append(value)
            else:
                _collect_ips(value, found)
    elif isinstance(node, list):
        for value in node:
            _collect_ips(value, found)


def _empty_targets() -> Dict[str, List[Dict[str, str]]]:
    return {key: [] for key in TARGET_KEYS}


def from_guardduty(event: Dict[str, Any], store: common.Store, execution: str = "") -> Dict[str, Any]:
    detail = event["detail"]
    account = detail["accountId"]
    region = detail.get("region") or event.get("region") or common.home_region()
    resource = detail.get("resource", {})
    targets = _empty_targets()

    key = resource.get("accessKeyDetails") or {}
    user_type, user_name, key_id = key.get("userType"), key.get("userName"), key.get("accessKeyId")
    if user_type == "IAMUser" and user_name:
        targets["users"].append({"account": account, "user": user_name})
        if key_id and key_id.startswith("AKIA"):
            targets["access_keys"].append({"account": account, "user": user_name, "access_key_id": key_id})
    elif user_type == "AssumedRole" and user_name:
        targets["roles"].append({"account": account, "role": user_name})

    instance_id = (resource.get("instanceDetails") or {}).get("instanceId")
    if instance_id:
        targets["instances"].append({"account": account, "region": region, "instance_id": instance_id})

    for bucket in resource.get("s3BucketDetails") or []:
        if bucket.get("name"):
            targets["buckets"].append({"account": account, "bucket": bucket["name"]})

    ips: List[str] = []
    _collect_ips(detail.get("service", {}), ips)
    service = detail.get("service", {})
    start = service.get("eventFirstSeen") or detail.get("createdAt") or common.iso(common.utcnow())

    incident_id = new_incident_id()
    claim = store.claim_finding(detail["id"], incident_id, execution)
    if claim and execution and claim["execution"] == execution:
        # a Lambda retry inside the execution that claimed the finding: carry on with its incident
        existing = store.get_incident(claim["owner"])
        if existing:
            return existing
        claim = None
    incident = {
        "incident_id": claim["owner"] if claim else incident_id,
        "source": "guardduty",
        "duplicate": claim is not None,
        "accounts": [account],
        "regions": sorted({region, common.home_region()}),
        "start_time": common.iso(common.parse_time(start)),
        "requested_tier": int(common.env("AUTO_MAX_TIER", "1")),
        "skip_tier1": False,
        "targets": targets,
        "threat_ips": ips[:20],
        "description": clean_text(f"GuardDuty {detail.get('type', 'finding')} (severity {detail.get('severity')}) "
                                  f"in account {account}, Region {region}. Finding {detail['id']}.", 1000),
        "requested_by": "guardduty",
        "finding": {"id": detail["id"], "type": detail.get("type"), "severity": detail.get("severity"),
                    "title": detail.get("title")},
    }
    if claim is None:
        validate(incident)
        store.put_incident(incident)
    return incident


def from_manual(request: Dict[str, Any], store: common.Store) -> Dict[str, Any]:
    tier = int(request.get("requested_tier", 1))
    if tier not in (1, 2, 3):
        raise ValueError("requested_tier must be 1, 2 or 3")

    existing = store.get_incident(request["incident_id"]) if request.get("incident_id") else None
    if request.get("incident_id") and not existing:
        raise ValueError(f"incident {request['incident_id']} not found")

    if existing:
        incident = dict(existing)
        targets = incident.get("targets") or _empty_targets()
        for key in TARGET_KEYS:  # new targets are added to the ones already known
            for item in request.get("targets", {}).get(key, []):
                if item not in targets.setdefault(key, []):
                    targets[key].append(item)
        for account in request.get("accounts", []):  # an escalation may add accounts
            if str(account) not in incident["accounts"]:
                incident["accounts"].append(str(account))
        incident.update(targets=targets, requested_tier=tier, duplicate=False,
                        requested_by=request.get("requested_by", incident.get("requested_by")),
                        skip_tier1=bool(request.get("skip_tier1", True)))
    else:
        accounts = [str(a) for a in request.get("accounts", [])]
        start = request.get("start_time") or common.iso(common.utcnow() - dt.timedelta(hours=24))
        targets = _empty_targets()
        for key in TARGET_KEYS:
            targets[key] = list(request.get("targets", {}).get(key, []))
        incident = {
            "incident_id": new_incident_id(),
            "source": "manual",
            "duplicate": False,
            "accounts": accounts,
            "regions": request.get("regions") or common.env_list("DEFAULT_REGIONS") or [common.home_region()],
            "start_time": common.iso(common.parse_time(start)),
            "requested_tier": tier,
            "skip_tier1": bool(request.get("skip_tier1", False)),
            "targets": targets,
            "threat_ips": list(request.get("threat_ips", []))[:20],
            "description": request.get("description", "Manual break-glass request."),
            "requested_by": request.get("requested_by", "unknown"),
        }
    incident["description"] = clean_text(incident.get("description"), 1000)
    incident["requested_by"] = clean_text(incident.get("requested_by"), 200) or "unknown"
    validate(incident)
    store.put_incident(incident)
    return incident


def normalize(event: Dict[str, Any], store: common.Store) -> Dict[str, Any]:
    raw = event.get("input") or {}
    if raw.get("source") == "aws.guardduty" or raw.get("detail-type") == "GuardDuty Finding":
        return from_guardduty(raw, store, str(event.get("execution") or ""))
    return from_manual(raw, store)
