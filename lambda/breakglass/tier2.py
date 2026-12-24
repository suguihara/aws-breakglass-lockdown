"""Tier 2: contain specific targets. Runs only after one approval.

Every change is recorded in DynamoDB with its original value before it is made, so the Unlock state
machine can put it back. Access keys are deactivated, never deleted, and are never re-enabled by Unlock.
"""
from __future__ import annotations

import datetime as dt
import json
import time
from typing import Any, Dict, List, Optional

from . import common

DENY_POLICY_NAME = "BreakGlassDenyAll"
REVOKE_POLICY_NAME = "AWSRevokeOlderSessions"
TERMINAL_COMMAND_STATES = {"Success", "Cancelled", "TimedOut", "Failed", "Cancelling"}


def _tags(incident_id: str) -> List[Dict[str, str]]:
    return [{"Key": "breakglass:incident", "Value": incident_id}]


def revoke_policy(issued_before: dt.datetime) -> Dict[str, Any]:
    """Same shape the IAM console uses for 'Revoke active sessions'."""
    return {"Version": "2012-10-17", "Statement": [{
        "Effect": "Deny", "Action": ["*"], "Resource": ["*"],
        "Condition": {"DateLessThan": {"aws:TokenIssueTime": common.iso(issued_before)}},
    }]}


def _already(store: common.Store, incident_id: str, kind: str, account: str, target: str,
             result: common.Result) -> bool:
    """A second run (an escalation re-runs Tier 2) must not record the contained state as the original."""
    if store.applied(incident_id, kind, account, target):
        result.ok(account=account, target=target, skipped="already contained in this incident")
        return True
    return False


def _skip_protected(account: str, result: common.Result) -> bool:
    if common.is_protected(account):
        result.ok(account=account, skipped="protected account")
        return True
    return False


# ---------------------------------------------------------------- memory capture (own state, before isolation)
def capture_memory(incident: Dict[str, Any]) -> Dict[str, Any]:
    """Runs the SSM document configured in MEMORY_CAPTURE_DOCUMENT on each target instance and waits."""
    result = common.Result("capture_memory")
    document = common.env("MEMORY_CAPTURE_DOCUMENT")
    instances = (incident.get("targets") or {}).get("instances", [])
    if not document:
        result.ok(note="MEMORY_CAPTURE_DOCUMENT not set: capture memory manually before approving Tier 2.")
        return result.out(captured=0)
    parameters = common.env_json("MEMORY_CAPTURE_PARAMETERS", {})
    deadline = time.time() + int(common.env("MEMORY_CAPTURE_TIMEOUT", "780"))
    pending = []
    for item in instances:
        if _skip_protected(item["account"], result):
            continue
        try:
            ssm = common.client(common.member_session(item["account"], incident["incident_id"]), "ssm", item["region"])
            command = ssm.send_command(InstanceIds=[item["instance_id"]], DocumentName=document,
                                       Parameters=parameters, Comment=f"break-glass {incident['incident_id']}"[:100])
            pending.append((ssm, item, command["Command"]["CommandId"]))
        except Exception as exc:  # noqa: BLE001
            result.fail(f"{item['account']}:{item['instance_id']}:send-command", exc)
    for ssm, item, command_id in pending:
        status = "Unknown"
        while time.time() < deadline:
            try:
                status = ssm.get_command_invocation(CommandId=command_id, InstanceId=item["instance_id"])["Status"]
            except Exception as exc:  # noqa: BLE001 - InvocationDoesNotExist right after send
                status = common.error_code(exc)
            if status in TERMINAL_COMMAND_STATES:
                break
            time.sleep(10)
        result.ok(instance=item["instance_id"], command_id=command_id, status=status)
    return result.out(captured=sum(1 for i in result.items if i.get("status") == "Success"))


# ---------------------------------------------------------------- IAM
def deactivate_access_key(store: common.Store, incident_id: str, item: Dict[str, str], result: common.Result) -> None:
    if _already(store, incident_id, "iam_access_key", item["account"], item["access_key_id"], result):
        return
    iam = common.client(common.member_session(item["account"], incident_id), "iam")
    keys = iam.list_access_keys(UserName=item["user"])["AccessKeyMetadata"]
    current = next((k for k in keys if k["AccessKeyId"] == item["access_key_id"]), None)
    if current is None:
        raise ValueError(f"access key {item['access_key_id']} not found for user {item['user']}")
    sk = store.record(incident_id, kind="iam_access_key", account=item["account"], target=item["access_key_id"],
                      original={"user": item["user"], "status": current["Status"]}, unlock_stage="none", tier="2")
    iam.update_access_key(UserName=item["user"], AccessKeyId=item["access_key_id"], Status="Inactive")
    store.mark(incident_id, sk, "applied")
    result.ok(access_key=item["access_key_id"], previous=current["Status"])


def deny_user(store: common.Store, incident_id: str, item: Dict[str, str], result: common.Result) -> None:
    """Unlock only deletes this policy; it never writes a stored document back."""
    if _already(store, incident_id, "iam_user_deny_all", item["account"], item["user"], result):
        return
    iam = common.client(common.member_session(item["account"], incident_id), "iam")
    iam.get_user(UserName=item["user"])  # fails early if the user does not exist
    sk = store.record(incident_id, kind="iam_user_deny_all", account=item["account"], target=item["user"],
                      original={"policy_name": DENY_POLICY_NAME}, unlock_stage="iam", tier="2")
    iam.put_user_policy(UserName=item["user"], PolicyName=DENY_POLICY_NAME,
                        PolicyDocument=json.dumps(common.DENY_ALL_POLICY))
    store.mark(incident_id, sk, "applied")
    result.ok(user=item["user"], policy=DENY_POLICY_NAME)


def revoke_role_sessions(store: common.Store, incident_id: str, account: str, role: str, result: common.Result,
                         tier: str = "2") -> None:
    iam = common.client(common.member_session(account, incident_id), "iam")
    previous: Optional[Dict[str, Any]] = None
    try:
        previous = iam.get_role_policy(RoleName=role, PolicyName=REVOKE_POLICY_NAME)["PolicyDocument"]
    except iam.exceptions.NoSuchEntityException:
        previous = None
    now = common.utcnow()
    sk = store.record(incident_id, kind="iam_role_revoke_sessions", account=account, target=role,
                      original={"policy": previous}, unlock_stage="none", tier=tier)
    iam.put_role_policy(RoleName=role, PolicyName=REVOKE_POLICY_NAME,
                        PolicyDocument=json.dumps(revoke_policy(now)))
    store.mark(incident_id, sk, "applied", {"issued_before": common.iso(now)})
    result.ok(role=role, sessions_issued_before=common.iso(now))


# ---------------------------------------------------------------- EC2 and network
def _isolation_group(ec2, store: common.Store, incident_id: str, account: str, region: str, vpc_id: str) -> str:
    name = f"breakglass-isolation-{incident_id}"
    found = ec2.describe_security_groups(Filters=[{"Name": "vpc-id", "Values": [vpc_id]},
                                                  {"Name": "group-name", "Values": [name]}])["SecurityGroups"]
    if found:
        return found[0]["GroupId"]
    group_id = ec2.create_security_group(
        GroupName=name, Description="Break-glass isolation: no inbound or outbound traffic", VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _tags(incident_id)}],
    )["GroupId"]
    sk = store.record(incident_id, kind="ec2_isolation_sg", account=account, region=region, target=group_id,
                      original={"vpc_id": vpc_id}, unlock_stage="network", tier="2")
    egress = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0].get("IpPermissionsEgress", [])
    if egress:
        ec2.revoke_security_group_egress(GroupId=group_id, IpPermissions=egress)
    store.mark(incident_id, sk, "applied")
    return group_id


def isolate_instance(store: common.Store, incident_id: str, item: Dict[str, str], result: common.Result) -> None:
    ec2 = common.client(common.member_session(item["account"], incident_id), "ec2", item["region"])
    instance = ec2.describe_instances(InstanceIds=[item["instance_id"]])["Reservations"][0]["Instances"][0]
    for eni in instance.get("NetworkInterfaces", []):
        for group in eni.get("Groups", []):
            name = group.get("GroupName", "")
            if name.startswith("breakglass-isolation-") and name != f"breakglass-isolation-{incident_id}":
                result.ok(instance=item["instance_id"], skipped=f"already isolated by {name[21:]}")
                return
    group_id = _isolation_group(ec2, store, incident_id, item["account"], item["region"], instance["VpcId"])
    for eni in instance.get("NetworkInterfaces", []):
        original = [g["GroupId"] for g in eni.get("Groups", [])]
        if original == [group_id]:
            continue
        sk = store.record(incident_id, kind="ec2_eni_groups", account=item["account"], region=item["region"],
                          target=eni["NetworkInterfaceId"],
                          original={"groups": original, "instance_id": item["instance_id"]},
                          unlock_stage="network", tier="2")
        ec2.modify_network_interface_attribute(NetworkInterfaceId=eni["NetworkInterfaceId"], Groups=[group_id])
        store.mark(incident_id, sk, "applied")
    ec2.create_tags(Resources=[item["instance_id"]],
                    Tags=_tags(incident_id) + [{"Key": "breakglass:state", "Value": "isolated"}])
    result.ok(instance=item["instance_id"], isolation_group=group_id)


def quarantine_subnet(store: common.Store, incident_id: str, item: Dict[str, str], result: common.Result) -> None:
    """Swaps the subnet's network ACL for a new, empty one (custom network ACLs deny all traffic)."""
    ec2 = common.client(common.member_session(item["account"], incident_id), "ec2", item["region"])
    acls = ec2.describe_network_acls(Filters=[{"Name": "association.subnet-id", "Values": [item["subnet_id"]]}])
    acl = acls["NetworkAcls"][0]
    owner = next((t["Value"] for t in acl.get("Tags", []) if t["Key"] == "breakglass:incident"), None)
    if owner:
        result.ok(subnet=item["subnet_id"], skipped=f"already quarantined by {owner}")
        return
    association = next(a for a in acl["Associations"] if a["SubnetId"] == item["subnet_id"])
    quarantine = ec2.create_network_acl(
        VpcId=acl["VpcId"], TagSpecifications=[{"ResourceType": "network-acl", "Tags": _tags(incident_id)}],
    )["NetworkAcl"]["NetworkAclId"]
    sk = store.record(incident_id, kind="subnet_network_acl", account=item["account"], region=item["region"],
                      target=item["subnet_id"],
                      original={"network_acl_id": acl["NetworkAclId"], "quarantine_acl_id": quarantine},
                      unlock_stage="network", tier="2")
    ec2.replace_network_acl_association(AssociationId=association["NetworkAclAssociationId"],
                                        NetworkAclId=quarantine)
    store.mark(incident_id, sk, "applied")
    result.ok(subnet=item["subnet_id"], previous_acl=acl["NetworkAclId"], quarantine_acl=quarantine)


# ---------------------------------------------------------------- S3
def block_bucket(store: common.Store, incident_id: str, item: Dict[str, str], result: common.Result) -> None:
    if _already(store, incident_id, "s3_public_access_block", item["account"], item["bucket"], result):
        return
    session = common.member_session(item["account"], incident_id)
    location = common.client(session, "s3").get_bucket_location(Bucket=item["bucket"]).get("LocationConstraint")
    s3 = common.client(session, "s3", location or "us-east-1")
    try:
        previous = s3.get_public_access_block(Bucket=item["bucket"])["PublicAccessBlockConfiguration"]
    except Exception as exc:  # noqa: BLE001
        if common.error_code(exc) != "NoSuchPublicAccessBlockConfiguration":
            raise
        previous = None
    sk = store.record(incident_id, kind="s3_public_access_block", account=item["account"],
                      region=location or "us-east-1", target=item["bucket"], original={"configuration": previous},
                      unlock_stage="network", tier="2")
    s3.put_public_access_block(Bucket=item["bucket"], PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    store.mark(incident_id, sk, "applied")
    result.ok(bucket=item["bucket"])


# ---------------------------------------------------------------- entry point
def contain(incident: Dict[str, Any]) -> Dict[str, Any]:
    result = common.Result("tier2")
    store = common.Store()
    incident_id = incident["incident_id"]
    targets = incident.get("targets") or {}
    steps = [
        ("access_keys", deactivate_access_key, "access_key_id"),
        ("users", deny_user, "user"),
        ("instances", isolate_instance, "instance_id"),
        ("subnets", quarantine_subnet, "subnet_id"),
        ("buckets", block_bucket, "bucket"),
    ]
    for kind, action, label in steps:
        for item in targets.get(kind, []):
            if _skip_protected(item["account"], result):
                continue
            try:
                action(store, incident_id, item, result)
            except Exception as exc:  # noqa: BLE001
                result.fail(f"{item['account']}:{kind}:{item.get(label)}", exc)
    for item in targets.get("roles", []):
        if _skip_protected(item["account"], result):
            continue
        try:
            revoke_role_sessions(store, incident_id, item["account"], item["role"], result)
        except Exception as exc:  # noqa: BLE001
            result.fail(f"{item['account']}:roles:{item['role']}", exc)
    return result.out(changes=len(result.items))
