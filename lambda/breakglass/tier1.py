"""Tier 1: preserve and diagnose. Runs without approval because it does not interrupt workloads.

The only changes Tier 1 makes are EBS snapshots, a new IAM credential report, and cancelling KMS key
deletions (plus re-enabling keys) that were requested after the incident started.
"""
from __future__ import annotations

import datetime as dt
import json
import time
from typing import Any, Dict, List

from . import common

LOGGING_EVENTS = ["StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors", "DeleteFlowLogs",
                  "DeleteDetector", "UpdateDetector"]
KMS_EVENTS = ["ScheduleKeyDeletion", "DisableKey"]


def _start(incident: Dict[str, Any]) -> dt.datetime:
    return common.parse_time(incident["start_time"])


def _lookup(cloudtrail, start: dt.datetime, limit: int, event_name: str = "") -> List[Dict[str, Any]]:
    kwargs: Dict[str, Any] = {"StartTime": start, "MaxResults": 50}
    if event_name:
        kwargs["LookupAttributes"] = [{"AttributeKey": "EventName", "AttributeValue": event_name}]
    events: List[Dict[str, Any]] = []
    while len(events) < limit:
        page = cloudtrail.lookup_events(**kwargs)
        events.extend(page.get("Events", []))
        if not page.get("NextToken"):
            break
        kwargs["NextToken"] = page["NextToken"]
    return events[:limit]


def _event_summary(event: Dict[str, Any]) -> Dict[str, Any]:
    raw = json.loads(event.get("CloudTrailEvent") or "{}")
    when = event.get("EventTime")
    return {
        "time": common.iso(when) if isinstance(when, dt.datetime) else when,
        "name": event.get("EventName"),
        "user": event.get("Username"),
        "source_ip": raw.get("sourceIPAddress"),
        "request": raw.get("requestParameters"),
    }


def open_case(incident: Dict[str, Any]) -> Dict[str, Any]:
    """Opens an AWS Security Incident Response case (resolver AWS by default)."""
    result = common.Result("open_case")
    provider = common.env("CASE_PROVIDER", "security-ir")
    if provider != "security-ir":
        result.ok(note="CASE_PROVIDER is not security-ir: open an AWS Support case manually.")
        return result.out(case_id=None)
    if incident.get("case_id"):
        result.ok(note="case already open")
        return result.out(case_id=incident["case_id"])
    try:
        sir = common.local_client("security-ir")
        request: Dict[str, Any] = {
            "clientToken": incident["incident_id"],
            "resolverType": common.env("CASE_RESOLVER", "AWS"),
            "title": f"[break-glass] {incident['incident_id']}"[:300],
            "description": _case_description(incident)[:8000],
            "engagementType": "Security Incident",
            "reportedIncidentStartDate": _start(incident),
            "impactedAccounts": incident["accounts"],
            "watchers": common.env_json("CASE_WATCHERS", []),
            "impactedAwsRegions": [{"region": r} for r in incident.get("regions", [])],
        }
        if incident.get("threat_ips"):
            request["threatActorIpAddresses"] = [{"ipAddress": ip} for ip in incident["threat_ips"]]
        case_id = sir.create_case(**request)["caseId"]
        common.Store().update_incident(incident["incident_id"], case_id=case_id)
        result.ok(case_id=case_id)
        return result.out(case_id=case_id)
    except Exception as exc:  # noqa: BLE001 - reported, the other Tier 1 branches keep running
        result.fail("security-ir:CreateCase", exc)
        return result.out(case_id=None)


def _case_description(incident: Dict[str, Any]) -> str:
    targets = {k: v for k, v in (incident.get("targets") or {}).items() if v}
    return "\n".join([
        incident.get("description", ""),
        f"Incident: {incident['incident_id']} (source: {incident.get('source')})",
        f"Affected accounts: {', '.join(incident['accounts'])}",
        f"Regions: {', '.join(incident.get('regions', []))}",
        f"First sign: {incident['start_time']}",
        f"Threat actor IPs: {', '.join(incident.get('threat_ips', [])) or 'unknown'}",
        f"Targets: {json.dumps(targets)}",
        "Opened automatically by the break-glass automation. Updates follow as case comments.",
    ])


def check_logging(incident: Dict[str, Any]) -> Dict[str, Any]:
    """Looks for logging tampering and confirms GuardDuty runs in every incident Region."""
    result = common.Result("check_logging")
    start = _start(incident)
    tampering = 0
    regions_without_guardduty: List[str] = []
    for account in incident["accounts"]:
        try:
            session = common.member_session(account, incident["incident_id"])
        except Exception as exc:  # noqa: BLE001
            result.fail(f"{account}:assume", exc)
            continue
        report: Dict[str, Any] = {"account": account, "regions": {}}
        for region in incident.get("regions", []):
            entry: Dict[str, Any] = {}
            try:
                cloudtrail = common.client(session, "cloudtrail", region)
                found = []
                for name in LOGGING_EVENTS:
                    found.extend(_event_summary(e) for e in _lookup(cloudtrail, start, 50, name))
                entry["tampering_events"] = found
                tampering += len(found)
            except Exception as exc:  # noqa: BLE001
                result.fail(f"{account}:{region}:cloudtrail", exc)
            try:
                guardduty = common.client(session, "guardduty", region)
                detectors = guardduty.list_detectors().get("DetectorIds", [])
                statuses = [guardduty.get_detector(DetectorId=d).get("Status") for d in detectors]
                entry["guardduty"] = statuses or ["NOT_ENABLED"]
                if "ENABLED" not in statuses:
                    regions_without_guardduty.append(f"{account}/{region}")
            except Exception as exc:  # noqa: BLE001
                result.fail(f"{account}:{region}:guardduty", exc)
            report["regions"][region] = entry
        uri = common.put_evidence(incident["incident_id"], account, "tier1/logging-check.json", report)
        result.ok(account=account, evidence=uri)
    return result.out(tampering_events=tampering, regions_without_guardduty=regions_without_guardduty)


def collect_evidence(incident: Dict[str, Any]) -> Dict[str, Any]:
    """EBS snapshots, IAM policies of the targets and a capped CloudTrail event history export."""
    result = common.Result("collect_evidence")
    incident_id = incident["incident_id"]
    targets = incident.get("targets") or {}
    max_events = int(common.env("EVENT_HISTORY_MAX", "1000"))
    tags = [{"Key": "breakglass:incident", "Value": incident_id}]
    snapshots = 0

    for item in targets.get("instances", []):
        try:
            session = common.member_session(item["account"], incident_id)
            ec2 = common.client(session, "ec2", item["region"])
            described = ec2.describe_instances(InstanceIds=[item["instance_id"]])
            common.put_evidence(incident_id, item["account"], f"tier1/ec2-{item['instance_id']}.json", described)
            created = ec2.create_snapshots(
                InstanceSpecification={"InstanceId": item["instance_id"], "ExcludeBootVolume": False},
                Description=f"break-glass evidence {incident_id}",
                TagSpecifications=[{"ResourceType": "snapshot", "Tags": tags}],
                CopyTagsFromSource="volume",
            )
            ids = [s["SnapshotId"] for s in created.get("Snapshots", [])]
            snapshots += len(ids)
            result.ok(instance=item["instance_id"], snapshots=ids)
        except Exception as exc:  # noqa: BLE001
            result.fail(f"{item.get('account')}:{item.get('instance_id')}:snapshot", exc)

    for kind, key in (("users", "user"), ("roles", "role")):
        for item in targets.get(kind, []):
            try:
                iam = common.client(common.member_session(item["account"], incident_id), "iam")
                doc = _iam_principal_dump(iam, kind, item[key])
                uri = common.put_evidence(incident_id, item["account"], f"tier1/iam-{key}-{item[key]}.json", doc)
                result.ok(principal=item[key], evidence=uri)
            except Exception as exc:  # noqa: BLE001
                result.fail(f"{item.get('account')}:{item.get(key)}:iam", exc)

    start = _start(incident)
    for account in incident["accounts"]:
        for region in incident.get("regions", []):
            try:
                cloudtrail = common.client(common.member_session(account, incident_id), "cloudtrail", region)
                events = [_event_summary(e) for e in _lookup(cloudtrail, start, max_events)]
                body = "\n".join(json.dumps(e, default=str) for e in events)
                uri = common.put_evidence(incident_id, account, f"tier1/event-history-{region}.jsonl", body,
                                          "application/x-ndjson")
                result.ok(account=account, region=region, events=len(events), evidence=uri)
            except Exception as exc:  # noqa: BLE001
                result.fail(f"{account}:{region}:event-history", exc)
    return result.out(snapshots=snapshots)


def _iam_principal_dump(iam, kind: str, name: str) -> Dict[str, Any]:
    doc: Dict[str, Any] = {}
    if kind == "users":
        doc["user"] = iam.get_user(UserName=name)["User"]
        doc["attached"] = iam.list_attached_user_policies(UserName=name)["AttachedPolicies"]
        doc["inline"] = {p: iam.get_user_policy(UserName=name, PolicyName=p)["PolicyDocument"]
                         for p in iam.list_user_policies(UserName=name)["PolicyNames"]}
        doc["groups"] = iam.list_groups_for_user(UserName=name)["Groups"]
        doc["access_keys"] = iam.list_access_keys(UserName=name)["AccessKeyMetadata"]
    else:
        doc["role"] = iam.get_role(RoleName=name)["Role"]
        doc["attached"] = iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]
        doc["inline"] = {p: iam.get_role_policy(RoleName=name, PolicyName=p)["PolicyDocument"]
                         for p in iam.list_role_policies(RoleName=name)["PolicyNames"]}
    return doc


def credential_report(incident: Dict[str, Any]) -> Dict[str, Any]:
    result = common.Result("credential_report")
    for account in incident["accounts"]:
        try:
            iam = common.client(common.member_session(account, incident["incident_id"]), "iam")
            for _ in range(30):
                if iam.generate_credential_report().get("State") == "COMPLETE":
                    break
                time.sleep(2)
            content = iam.get_credential_report()["Content"]
            uri = common.put_evidence(incident["incident_id"], account, "tier1/credential-report.csv", content,
                                      "text/csv")
            result.ok(account=account, evidence=uri)
        except Exception as exc:  # noqa: BLE001
            result.fail(f"{account}:credential-report", exc)
    return result.out()


def cost_report(incident: Dict[str, Any]) -> Dict[str, Any]:
    """Daily cost by Region and service since the first sign, from each affected account."""
    result = common.Result("cost_report")
    start = _start(incident).date()
    end = common.utcnow().date() + dt.timedelta(days=1)
    if (end - start).days < 1:
        start = end - dt.timedelta(days=1)
    top: List[Dict[str, Any]] = []
    for account in incident["accounts"]:
        try:
            ce = common.client(common.member_session(account, incident["incident_id"]), "ce", "us-east-1")
            data = ce.get_cost_and_usage(
                TimePeriod={"Start": start.isoformat(), "End": end.isoformat()},
                Granularity="DAILY", Metrics=["UnblendedCost"],
                GroupBy=[{"Type": "DIMENSION", "Key": "REGION"}, {"Type": "DIMENSION", "Key": "SERVICE"}],
            )
            uri = common.put_evidence(incident["incident_id"], account, "tier1/cost-by-region-service.json", data)
            totals: Dict[str, float] = {}
            for day in data.get("ResultsByTime", []):
                for group in day.get("Groups", []):
                    key = " / ".join(group["Keys"])
                    totals[key] = totals.get(key, 0.0) + float(group["Metrics"]["UnblendedCost"]["Amount"])
            for key, amount in sorted(totals.items(), key=lambda kv: kv[1], reverse=True)[:5]:
                top.append({"account": account, "region_service": key, "amount": round(amount, 2)})
            result.ok(account=account, evidence=uri)
        except Exception as exc:  # noqa: BLE001
            result.fail(f"{account}:cost-explorer", exc)
    return result.out(top_spend=top)


def protect_kms(incident: Dict[str, Any]) -> Dict[str, Any]:
    """Cancels KMS key deletions scheduled since the first sign and re-enables keys disabled since then."""
    result = common.Result("protect_kms")
    store = common.Store()
    start = _start(incident)
    for account in incident["accounts"]:
        for region in incident.get("regions", []):
            try:
                session = common.member_session(account, incident["incident_id"])
                cloudtrail = common.client(session, "cloudtrail", region)
                kms = common.client(session, "kms", region)
                key_ids = set()
                for name in KMS_EVENTS:
                    for event in _lookup(cloudtrail, start, 200, name):
                        params = json.loads(event.get("CloudTrailEvent") or "{}").get("requestParameters") or {}
                        if params.get("keyId"):
                            key_ids.add(params["keyId"])
                for key_id in sorted(key_ids):
                    _restore_key(kms, store, incident["incident_id"], account, region, key_id, result)
            except Exception as exc:  # noqa: BLE001
                result.fail(f"{account}:{region}:kms", exc)
    return result.out(keys_restored=len(result.items))


def _restore_key(kms, store: common.Store, incident_id: str, account: str, region: str, key_id: str,
                 result: common.Result) -> None:
    try:
        meta = kms.describe_key(KeyId=key_id)["KeyMetadata"]
        state = meta["KeyState"]
        if state not in ("PendingDeletion", "Disabled"):
            return
        sk = store.record(incident_id, kind="kms_key", account=account, region=region, target=meta["Arn"],
                          original={"state": state, "deletion_date": meta.get("DeletionDate")},
                          unlock_stage="none", tier="1")
        if state == "PendingDeletion":
            kms.cancel_key_deletion(KeyId=meta["KeyId"])
        kms.enable_key(KeyId=meta["KeyId"])
        store.mark(incident_id, sk, "applied")
        result.ok(key=meta["Arn"], previous_state=state)
    except Exception as exc:  # noqa: BLE001
        result.fail(f"{account}:{region}:{key_id}", exc)
