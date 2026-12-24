"""Tier 3: account lockdown. Runs only after two approvals from distinct identities.

Order per account: move the account to the Quarantine OU first (its SCP denies everything except the
break-glass and containment roles and any exempt incident response roles), then revoke every role session,
then optionally delete root credentials (opt-in, cannot be undone by Unlock).
"""
from __future__ import annotations

import fnmatch
from typing import Any, Dict

import boto3

from . import common, tier2

SKIPPED_ROLE_PATHS = ("/aws-service-role/", "/aws-reserved/")


def is_exempt(role: Dict[str, Any]) -> bool:
    """Break-glass roles are exempt only on their own path, which the organization SCP protects; a look-alike
    name elsewhere is revoked like any other role."""
    own = {common.env("CONTAINMENT_ROLE_NAME", "BreakGlassContainmentRole"),
           common.env("BREAKGLASS_ROLE_NAME", "BreakGlass-IR")}
    if role.get("Path") == common.role_path() and role["RoleName"] in own:
        return True
    return any(fnmatch.fnmatch(role["RoleName"], p) for p in common.env_json("EXEMPT_ROLE_PATTERNS", []))


def quarantine_ou_id(org) -> str:
    name = common.env("QUARANTINE_OU_NAME", "Quarantine")
    root = org.list_roots()["Roots"][0]["Id"]
    paginator = org.get_paginator("list_organizational_units_for_parent")
    for page in paginator.paginate(ParentId=root):
        for ou in page["OrganizationalUnits"]:
            if ou["Name"] == name:
                return ou["Id"]
    raise RuntimeError(f"Quarantine OU '{name}' not found under the organization root")


def revoke_all_sessions(store: common.Store, incident_id: str, account: str, result: common.Result) -> int:
    iam = common.client(common.member_session(account, incident_id), "iam")
    count = 0
    for page in iam.get_paginator("list_roles").paginate():
        for role in page["Roles"]:
            name, path = role["RoleName"], role.get("Path", "/")
            if path.startswith(SKIPPED_ROLE_PATHS) or is_exempt(role):
                continue
            try:
                tier2.revoke_role_sessions(store, incident_id, account, name, result, tier="3")
                count += 1
            except Exception as exc:  # noqa: BLE001
                result.fail(f"{account}:revoke:{name}", exc)
    return count


def delete_root_credentials(store: common.Store, incident_id: str, account: str, result: common.Result) -> None:
    """Uses centralized root access (sts:AssumeRoot) from the management account."""
    region = common.home_region()
    sts = common.org_session(incident_id).client("sts", region_name=region,
                                                 endpoint_url=f"https://sts.{region}.amazonaws.com")
    creds = sts.assume_root(
        TargetPrincipal=account,
        TaskPolicyArn={"arn": f"arn:{common.partition()}:iam::aws:policy/root-task/IAMDeleteRootUserCredentials"},
        DurationSeconds=900,
    )["Credentials"]
    iam = boto3.client("iam", aws_access_key_id=creds["AccessKeyId"], aws_secret_access_key=creds["SecretAccessKey"],
                       aws_session_token=creds["SessionToken"], config=common.BOTO_CONFIG)
    removed: Dict[str, Any] = {"password": False, "access_keys": [], "signing_certificates": [], "mfa_devices": []}
    sk = store.record(incident_id, kind="root_credentials", account=account, target="root",
                      original={"note": "deleted root credentials cannot be restored automatically"},
                      unlock_stage="none", tier="3")
    try:
        iam.get_login_profile()
        iam.delete_login_profile()
        removed["password"] = True
    except iam.exceptions.NoSuchEntityException:
        pass
    for key in iam.list_access_keys().get("AccessKeyMetadata", []):
        iam.delete_access_key(AccessKeyId=key["AccessKeyId"])
        removed["access_keys"].append(key["AccessKeyId"])
    for cert in iam.list_signing_certificates().get("Certificates", []):
        iam.delete_signing_certificate(CertificateId=cert["CertificateId"])
        removed["signing_certificates"].append(cert["CertificateId"])
    for device in iam.list_mfa_devices().get("MFADevices", []):
        iam.deactivate_mfa_device(SerialNumber=device["SerialNumber"])
        removed["mfa_devices"].append(device["SerialNumber"])
    store.mark(incident_id, sk, "applied", removed)
    result.ok(account=account, root_credentials_removed=removed)


def move_to_quarantine(store: common.Store, incident_id: str, account: str, result: common.Result) -> None:
    org = common.client(common.org_session(incident_id), "organizations")
    target = quarantine_ou_id(org)
    parent = org.list_parents(ChildId=account)["Parents"][0]["Id"]
    if parent == target or store.applied(incident_id, "account_ou", account, account):
        result.ok(account=account, note="already in the Quarantine OU")
        return
    sk = store.record(incident_id, kind="account_ou", account=account, target=account,
                      original={"parent_id": parent, "quarantine_ou_id": target}, unlock_stage="organization",
                      tier="3")
    org.move_account(AccountId=account, SourceParentId=parent, DestinationParentId=target)
    store.mark(incident_id, sk, "applied")
    result.ok(account=account, moved_from=parent, moved_to=target)


def lockdown(incident: Dict[str, Any]) -> Dict[str, Any]:
    result = common.Result("tier3")
    store = common.Store()
    incident_id = incident["incident_id"]
    revoked = 0
    for account in incident["accounts"]:
        if common.is_protected(account):
            result.ok(account=account, skipped="protected account")
            continue
        try:
            move_to_quarantine(store, incident_id, account, result)
        except Exception as exc:  # noqa: BLE001
            result.fail(f"{account}:quarantine-ou", exc)
        try:
            revoked += revoke_all_sessions(store, incident_id, account, result)
        except Exception as exc:  # noqa: BLE001
            result.fail(f"{account}:revoke-all", exc)
        if common.env_bool("DELETE_ROOT_CREDENTIALS"):
            try:
                delete_root_credentials(store, incident_id, account, result)
            except Exception as exc:  # noqa: BLE001
                result.fail(f"{account}:root-credentials", exc)
    return result.out(roles_revoked=revoked)
