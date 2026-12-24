"""Rollback: returns access in stages using the original values recorded by Tiers 2 and 3.

Stages run in this order, each after its own approval: organization (account back to its OU),
network (security groups, network ACLs, S3 public access block) and iam (deny-all policies removed).
Deactivated access keys, revoked sessions, KMS changes and deleted root credentials are reported
but never undone: new credentials replace the old ones.
"""
from __future__ import annotations

from typing import Any, Dict, Tuple

from . import common

STAGES = ["organization", "network", "iam"]
# "already gone" errors: a retried restore counts as done
GONE = {"NoSuchEntity", "InvalidGroup.NotFound", "InvalidNetworkAclID.NotFound", "InvalidNetworkInterfaceID.NotFound",
        "NoSuchBucket"}
# lower runs first inside a stage: ENIs leave the isolation group before the group is deleted
PRIORITY = {"account_ou": 0, "ec2_eni_groups": 0, "subnet_network_acl": 1, "s3_public_access_block": 1,
            "iam_user_deny_all": 0, "ec2_isolation_sg": 9}


def plan(incident_id: str) -> Dict[str, Any]:
    store = common.Store()
    if not store.get_incident(incident_id):
        raise ValueError(f"incident {incident_id} not found")
    actions = [a for a in store.actions(incident_id) if a.get("status") == "applied"]
    stages = [s for s in STAGES if any(a["unlock_stage"] == s for a in actions)]
    manual = [{"kind": a["kind"], "account": a["account"], "target": a["target"]}
              for a in actions if a["unlock_stage"] == "none"]
    return {"incident_id": incident_id, "stages": stages, "manual_follow_up": manual}


def _restore(action: Dict[str, Any], incident_id: str) -> Dict[str, Any]:
    kind, account, original = action["kind"], action["account"], action["original"] or {}
    if kind == "account_ou":
        org = common.client(common.org_session(incident_id), "organizations")
        current = org.list_parents(ChildId=account)["Parents"][0]["Id"]
        if current != original["parent_id"]:
            org.move_account(AccountId=account, SourceParentId=current, DestinationParentId=original["parent_id"])
        return {"account": account, "parent_id": original["parent_id"]}

    session = common.member_session(account, incident_id)
    if kind == "ec2_eni_groups":
        ec2 = common.client(session, "ec2", action["region"])
        ec2.modify_network_interface_attribute(NetworkInterfaceId=action["target"], Groups=original["groups"])
        return {"eni": action["target"], "groups": original["groups"]}
    if kind == "subnet_network_acl":
        ec2 = common.client(session, "ec2", action["region"])
        acl = ec2.describe_network_acls(
            Filters=[{"Name": "association.subnet-id", "Values": [action["target"]]}])["NetworkAcls"][0]
        association = next(a for a in acl["Associations"] if a["SubnetId"] == action["target"])
        if acl["NetworkAclId"] != original["network_acl_id"]:
            ec2.replace_network_acl_association(AssociationId=association["NetworkAclAssociationId"],
                                                NetworkAclId=original["network_acl_id"])
        try:
            ec2.delete_network_acl(NetworkAclId=original["quarantine_acl_id"])
        except Exception as exc:  # noqa: BLE001 - still associated elsewhere or already gone
            common.LOG.warning("quarantine ACL not deleted: %s", common.error_code(exc))
        return {"subnet": action["target"], "network_acl_id": original["network_acl_id"]}
    if kind == "s3_public_access_block":
        s3 = common.client(session, "s3", action["region"])
        if original.get("configuration"):
            s3.put_public_access_block(Bucket=action["target"],
                                       PublicAccessBlockConfiguration=original["configuration"])
        else:
            s3.delete_public_access_block(Bucket=action["target"])
        return {"bucket": action["target"]}
    if kind == "ec2_isolation_sg":
        ec2 = common.client(session, "ec2", action["region"])
        ec2.delete_security_group(GroupId=action["target"])
        return {"deleted_group": action["target"]}
    if kind == "iam_user_deny_all":
        # only ever deletes the break-glass policy: nothing stored in the table is written back to IAM
        common.client(session, "iam").delete_user_policy(UserName=action["target"], PolicyName="BreakGlassDenyAll")
        return {"user": action["target"]}
    raise ValueError(f"no restore for kind {kind}")


def restore_stage(incident_id: str, stage: str) -> Dict[str, Any]:
    if stage not in STAGES:
        raise ValueError(f"unknown stage {stage}")
    store = common.Store()
    result = common.Result(f"unlock-{stage}")
    applied = sorted((a for a in store.actions(incident_id)
                      if a["unlock_stage"] == stage and a.get("status") == "applied"), key=lambda a: a["item"])
    # one restore per target, from its oldest record: that one holds the value before the incident
    oldest: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    for action in applied:
        key = (action["kind"], action["account"], action["target"])
        if key in oldest:
            store.mark(incident_id, action["item"], "superseded", {"by": oldest[key]["item"]})
        else:
            oldest[key] = action
    for action in sorted(oldest.values(), key=lambda a: (PRIORITY.get(a["kind"], 5), a["item"])):
        try:
            try:
                detail = _restore(action, incident_id)
            except Exception as exc:  # noqa: BLE001
                if common.error_code(exc) not in GONE:
                    raise
                detail = {"note": f"already gone ({common.error_code(exc)})"}
            store.mark(incident_id, action["item"], "restored", detail)
            result.ok(kind=action["kind"], target=action["target"], **detail)
        except Exception as exc:  # noqa: BLE001
            result.fail(f"{action['account']}:{action['kind']}:{action['target']}", exc)
    return result.out(restored=len(result.items))
