"""Shared helpers: configuration, cross-account sessions, state records, evidence and notifications."""
from __future__ import annotations

import datetime as dt
import json
import logging
import os
import uuid
from typing import Any, Dict, List, Optional, Tuple

import boto3
from boto3.dynamodb.conditions import Key
from botocore.config import Config
from botocore.exceptions import ClientError

LOG = logging.getLogger("breakglass")
LOG.setLevel(logging.INFO)
BOTO_CONFIG = Config(retries={"max_attempts": 10, "mode": "adaptive"})

DENY_ALL_POLICY = {"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}


# ---------------------------------------------------------------- configuration
def env(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


def env_list(name: str) -> List[str]:
    return [v.strip() for v in env(name).split(",") if v.strip()]


def env_json(name: str, default: Any) -> Any:
    raw = env(name)
    return json.loads(raw) if raw else default


def env_bool(name: str) -> bool:
    return env(name, "false").lower() == "true"


def home_region() -> str:
    return env("AWS_REGION", "us-east-1")


def partition() -> str:
    return env("PARTITION", "aws")


def is_protected(account_id: str) -> bool:
    """Accounts the automation must never contain (management, security, log archive)."""
    return account_id in env_list("PROTECTED_ACCOUNTS")


# ---------------------------------------------------------------- time
def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def iso(value: dt.datetime) -> str:
    return value.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(value: str) -> dt.datetime:
    text = value.strip().replace("Z", "+00:00")
    if "." in text:  # normalise fractional seconds to 6 digits for Python 3.9+
        head, tail = text.split(".", 1)
        digits = "".join(ch for ch in tail if ch.isdigit())
        rest = tail[len(digits):]
        text = f"{head}.{digits[:6].ljust(6, '0')}{rest}"
    parsed = dt.datetime.fromisoformat(text)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=dt.timezone.utc)


# ---------------------------------------------------------------- sessions
_SESSIONS: Dict[str, Tuple[boto3.Session, dt.datetime]] = {}


def _assume(role_arn: str, session_name: str) -> boto3.Session:
    cache_key = f"{role_arn}|{session_name}"
    cached = _SESSIONS.get(cache_key)
    if cached and cached[1] - utcnow() > dt.timedelta(minutes=10):
        return cached[0]
    sts = boto3.client("sts", region_name=home_region(), config=BOTO_CONFIG)
    creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=session_name[:64])["Credentials"]
    session = boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
    )
    _SESSIONS[cache_key] = (session, creds["Expiration"])
    return session


def role_path() -> str:
    """IAM path of the roles the StackSet creates, such as /breakglass/."""
    path = env("ROLE_PATH", "/breakglass/")
    return path if path.endswith("/") else path + "/"


def member_session(account_id: str, incident_id: str = "") -> boto3.Session:
    """Session in a member account through the containment role deployed by the StackSet."""
    role = env("CONTAINMENT_ROLE_NAME", "BreakGlassContainmentRole")
    arn = f"arn:{partition()}:iam::{account_id}:role{role_path()}{role}"
    return _assume(arn, f"breakglass-{incident_id or 'ops'}")


def org_session(incident_id: str = "") -> boto3.Session:
    """Session in the management account through the quarantine role."""
    return _assume(env("ORG_ROLE_ARN"), f"breakglass-{incident_id or 'ops'}")


def client(session: boto3.Session, service: str, region: Optional[str] = None):
    return session.client(service, region_name=region or home_region(), config=BOTO_CONFIG)


def local_client(service: str, region: Optional[str] = None):
    return boto3.client(service, region_name=region or home_region(), config=BOTO_CONFIG)


def error_code(exc: Exception) -> str:
    if isinstance(exc, ClientError):
        return exc.response.get("Error", {}).get("Code", "ClientError")
    return type(exc).__name__


# ---------------------------------------------------------------- state store
class Store:
    """DynamoDB table holding incidents, approvals and every change made (with its original value)."""

    def __init__(self, table_name: Optional[str] = None):
        resource = boto3.resource("dynamodb", region_name=home_region(), config=BOTO_CONFIG)
        self.table = resource.Table(table_name or env("TABLE_NAME"))

    # incidents
    def put_incident(self, incident: Dict[str, Any]) -> None:
        item = {"incident_id": incident["incident_id"], "item": "incident", "doc": json.dumps(incident, default=str),
                "created_at": iso(utcnow())}
        self.table.put_item(Item=item)

    def get_incident(self, incident_id: str) -> Optional[Dict[str, Any]]:
        item = self.table.get_item(Key={"incident_id": incident_id, "item": "incident"}).get("Item")
        return json.loads(item["doc"]) if item else None

    def update_incident(self, incident_id: str, **fields: Any) -> Dict[str, Any]:
        incident = self.get_incident(incident_id) or {"incident_id": incident_id}
        incident.update(fields)
        self.put_incident(incident)
        return incident

    def claim_finding(self, finding_id: str, incident_id: str, execution: str = "") -> Optional[Dict[str, str]]:
        """Returns None when the finding is new, or {owner, execution} of the incident that already owns it."""
        try:
            self.table.put_item(
                Item={"incident_id": f"finding#{finding_id}", "item": "owner", "owner": incident_id,
                      "execution": execution, "created_at": iso(utcnow())},
                ConditionExpression="attribute_not_exists(incident_id)",
            )
            return None
        except ClientError as exc:
            if error_code(exc) != "ConditionalCheckFailedException":
                raise
            item = self.table.get_item(Key={"incident_id": f"finding#{finding_id}", "item": "owner"}).get("Item", {})
            return {"owner": item.get("owner", "unknown"), "execution": item.get("execution", "")}

    # change records
    def record(self, incident_id: str, *, kind: str, account: str, target: str, original: Any,
               unlock_stage: str, region: str = "", tier: str = "") -> str:
        sk = f"action#{iso(utcnow())}#{uuid.uuid4().hex[:8]}"
        self.table.put_item(Item={
            "incident_id": incident_id, "item": sk, "kind": kind, "account": account, "region": region,
            "target": target, "original": json.dumps(original, default=str), "unlock_stage": unlock_stage,
            "tier": tier, "status": "pending", "at": iso(utcnow()),
        })
        return sk

    def mark(self, incident_id: str, sk: str, status: str, detail: Any = None) -> None:
        names = {"#s": "status", "#u": "updated_at"}
        values = {":s": status, ":u": iso(utcnow())}
        expr = "SET #s = :s, #u = :u"
        if detail is not None:
            names["#d"] = "detail"
            values[":d"] = json.dumps(detail, default=str)
            expr += ", #d = :d"
        self.table.update_item(Key={"incident_id": incident_id, "item": sk}, UpdateExpression=expr,
                               ExpressionAttributeNames=names, ExpressionAttributeValues=values)

    def actions(self, incident_id: str) -> List[Dict[str, Any]]:
        items: List[Dict[str, Any]] = []
        kwargs = {"KeyConditionExpression": Key("incident_id").eq(incident_id) & Key("item").begins_with("action#")}
        while True:
            page = self.table.query(**kwargs)
            items.extend(page.get("Items", []))
            if "LastEvaluatedKey" not in page:
                break
            kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]
        for item in items:
            item["original"] = json.loads(item.get("original") or "null")
            item["detail"] = json.loads(item["detail"]) if item.get("detail") else None
        return items

    def applied(self, incident_id: str, kind: str, account: str, target: str) -> bool:
        """True when this incident already changed this target (so a second run does not overwrite the original)."""
        return any(a["kind"] == kind and a["account"] == account and a["target"] == target
                   and a.get("status") == "applied" for a in self.actions(incident_id))

    # approvals
    def approval_key(self, incident_id: str, gate: str) -> Dict[str, str]:
        return {"incident_id": incident_id, "item": f"approval#{gate}"}


# ---------------------------------------------------------------- evidence and notifications
def put_evidence(incident_id: str, account: str, name: str, body: Any, content_type: str = "application/json") -> str:
    if isinstance(body, (bytes, str)):
        data = body
    else:
        data = json.dumps(body, default=str, indent=1)
    bucket = env("EVIDENCE_BUCKET")
    key = f"{incident_id}/{account}/{name}"
    local_client("s3").put_object(Bucket=bucket, Key=key, Body=data, ContentType=content_type,
                                  ChecksumAlgorithm="SHA256")
    return f"s3://{bucket}/{key}"


def publish(subject: str, message: str, escalation: bool = False) -> None:
    topic = env("ESCALATION_TOPIC_ARN" if escalation else "TOPIC_ARN")
    if not topic:
        LOG.warning("no topic configured; message not sent: %s", subject)
        return
    clean = "".join(ch if 32 <= ord(ch) < 127 else "-" for ch in subject)[:99]
    local_client("sns").publish(TopicArn=topic, Subject=clean, Message=message)


class Result:
    """Collects per-target outcomes so one failure does not stop the rest of a tier."""

    def __init__(self, name: str):
        self.name = name
        self.items: List[Dict[str, Any]] = []
        self.errors: List[Dict[str, str]] = []

    def ok(self, **fields: Any) -> None:
        self.items.append(fields)

    def fail(self, where: str, exc: Exception) -> None:
        LOG.exception("%s failed at %s", self.name, where)
        self.errors.append({"where": where, "error": error_code(exc), "message": str(exc)[:500]})

    def out(self, **summary: Any) -> Dict[str, Any]:
        if self.errors and not self.items:
            status = "error"
        elif self.errors:
            status = "partial"
        else:
            status = "ok"
        return {"name": self.name, "status": status, "summary": summary, "items": self.items[:200],
                "errors": self.errors[:50]}
