import json

import boto3
import pytest
from botocore.stub import ANY, Stubber

from breakglass import approvals, common, handler, normalize, tier1, tier2, tier3, unlock

ACCOUNT = "123456789012"


def guardduty_event(finding_id="f-1"):
    return {
        "source": "aws.guardduty", "detail-type": "GuardDuty Finding", "region": "us-east-1",
        "detail": {
            "id": finding_id, "accountId": ACCOUNT, "region": "us-east-1", "severity": 8,
            "type": "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS",
            "createdAt": "2026-01-15T03:10:00.123Z",
            "resource": {
                "accessKeyDetails": {"userType": "IAMUser", "userName": "test", "accessKeyId": "AKIAEXAMPLE123456789"},
                "instanceDetails": {"instanceId": "i-0123456789abcdef0"},
            },
            "service": {"eventFirstSeen": "2026-01-15T03:10:00Z",
                        "action": {"awsApiCallAction": {"remoteIpDetails": {"ipAddressV4": "198.51.100.7"}}}},
        },
    }


def incident(**targets):
    base = {key: [] for key in normalize.TARGET_KEYS}
    base.update(targets)
    doc = {"incident_id": "inc-test", "source": "manual", "accounts": [ACCOUNT], "regions": ["us-east-1"],
           "start_time": "2026-01-15T00:00:00Z", "requested_tier": 3, "targets": base}
    common.Store().put_incident(doc)
    return doc


# ---------------------------------------------------------------- normalize
def test_guardduty_finding_becomes_incident_and_duplicates_are_ignored(aws, monkeypatch):
    monkeypatch.setenv("AUTO_MAX_TIER", "1")
    first = normalize.normalize({"input": guardduty_event()}, common.Store())
    assert first["duplicate"] is False and first["requested_tier"] == 1
    assert first["targets"]["access_keys"] == [{"account": ACCOUNT, "user": "test",
                                                "access_key_id": "AKIAEXAMPLE123456789"}]
    assert first["targets"]["instances"][0]["instance_id"] == "i-0123456789abcdef0"
    assert first["threat_ips"] == ["198.51.100.7"]
    second = normalize.normalize({"input": guardduty_event()}, common.Store())
    assert second["duplicate"] is True and second["incident_id"] == first["incident_id"]


@pytest.mark.parametrize("request_doc", [
    {"accounts": ["123"]},
    {"accounts": [ACCOUNT], "requested_tier": 4},
    {"accounts": [ACCOUNT], "targets": {"users": [{"account": "x", "user": "u"}]}},
    {"incident_id": "inc-missing"},
])
def test_manual_request_validation(aws, request_doc):
    with pytest.raises(ValueError):
        normalize.normalize({"input": request_doc}, common.Store())


def test_manual_request_reuses_incident_and_merges_targets(aws):
    first = normalize.normalize({"input": {"accounts": [ACCOUNT], "requested_tier": 1}}, common.Store())
    again = normalize.normalize({"input": {"incident_id": first["incident_id"], "requested_tier": 2,
                                           "targets": {"users": [{"account": ACCOUNT, "user": "u"}]}}},
                                common.Store())
    assert again["incident_id"] == first["incident_id"]
    assert again["skip_tier1"] is True and again["requested_tier"] == 2
    assert again["targets"]["users"] == [{"account": ACCOUNT, "user": "u"}]


# ---------------------------------------------------------------- tier 2 + unlock: IAM
def test_tier2_iam_containment_and_unlock(aws):
    iam = boto3.client("iam")
    iam.create_user(UserName="test")
    key_id = iam.create_access_key(UserName="test")["AccessKey"]["AccessKeyId"]
    iam.create_role(RoleName="app", AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": []}))
    inc = incident(access_keys=[{"account": ACCOUNT, "user": "test", "access_key_id": key_id}],
                   users=[{"account": ACCOUNT, "user": "test"}], roles=[{"account": ACCOUNT, "role": "app"}])

    out = tier2.contain(inc)
    assert out["status"] == "ok", out
    assert iam.list_access_keys(UserName="test")["AccessKeyMetadata"][0]["Status"] == "Inactive"
    assert "BreakGlassDenyAll" in iam.list_user_policies(UserName="test")["PolicyNames"]
    revoke = iam.get_role_policy(RoleName="app", PolicyName="AWSRevokeOlderSessions")["PolicyDocument"]
    assert "aws:TokenIssueTime" in json.dumps(revoke)

    plan = unlock.plan("inc-test")
    assert plan["stages"] == ["iam"]
    assert {m["kind"] for m in plan["manual_follow_up"]} == {"iam_access_key", "iam_role_revoke_sessions"}
    restored = unlock.restore_stage("inc-test", "iam")
    assert restored["status"] == "ok"
    assert iam.list_user_policies(UserName="test")["PolicyNames"] == []
    # access keys are never re-enabled by the automation
    assert iam.list_access_keys(UserName="test")["AccessKeyMetadata"][0]["Status"] == "Inactive"


# ---------------------------------------------------------------- tier 2 + unlock: network
class Ec2Spy:
    """moto appends groups on ModifyNetworkInterfaceAttribute (AWS replaces them), so record the calls."""

    def __init__(self, real, calls):
        self._real, self._calls = real, calls

    def modify_network_interface_attribute(self, **kwargs):
        self._calls.append(kwargs)

    def delete_security_group(self, **kwargs):
        self._calls.append({"deleted": kwargs["GroupId"]})

    def __getattr__(self, name):
        return getattr(self._real, name)


def test_tier2_network_isolation_and_unlock(aws, monkeypatch):
    ec2 = boto3.client("ec2", region_name="us-east-1")
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.0.1.0/24")["Subnet"]["SubnetId"]
    app_sg = ec2.create_security_group(GroupName="app", Description="app", VpcId=vpc)["GroupId"]
    image = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    reservation = ec2.run_instances(ImageId=image, MinCount=1, MaxCount=1, SubnetId=subnet, SecurityGroupIds=[app_sg])
    instance = reservation["Instances"][0]["InstanceId"]
    eni = reservation["Instances"][0]["NetworkInterfaces"][0]["NetworkInterfaceId"]
    original_acl = ec2.describe_network_acls(
        Filters=[{"Name": "association.subnet-id", "Values": [subnet]}])["NetworkAcls"][0]["NetworkAclId"]
    calls = []
    real_client = common.client
    monkeypatch.setattr(common, "client", lambda session, service, region=None: (
        Ec2Spy(real_client(session, service, region), calls) if service == "ec2"
        else real_client(session, service, region)))
    inc = incident(instances=[{"account": ACCOUNT, "region": "us-east-1", "instance_id": instance}],
                   subnets=[{"account": ACCOUNT, "region": "us-east-1", "subnet_id": subnet}])

    out = tier2.contain(inc)
    assert out["status"] == "ok", out
    isolation = out["items"][0]["isolation_group"]
    assert calls == [{"NetworkInterfaceId": eni, "Groups": [isolation]}]
    group = ec2.describe_security_groups(GroupIds=[isolation])["SecurityGroups"][0]
    assert group["IpPermissions"] == [] and group["IpPermissionsEgress"] == []
    current_acl = ec2.describe_network_acls(
        Filters=[{"Name": "association.subnet-id", "Values": [subnet]}])["NetworkAcls"][0]["NetworkAclId"]
    assert current_acl != original_acl

    assert unlock.plan("inc-test")["stages"] == ["network"]
    restored = unlock.restore_stage("inc-test", "network")
    assert restored["status"] == "ok", restored
    # ENIs go back first; the isolation group is deleted last
    assert calls[1:] == [{"NetworkInterfaceId": eni, "Groups": [app_sg]}, {"deleted": isolation}]
    acls = ec2.describe_network_acls(Filters=[{"Name": "association.subnet-id", "Values": [subnet]}])["NetworkAcls"]
    assert acls[0]["NetworkAclId"] == original_acl


def test_tier2_bucket_public_access_block_and_unlock(aws):
    s3 = boto3.client("s3")
    s3.create_bucket(Bucket="customer-data")
    inc = incident(buckets=[{"account": ACCOUNT, "bucket": "customer-data"}])
    assert tier2.contain(inc)["status"] == "ok"
    assert s3.get_public_access_block(Bucket="customer-data")["PublicAccessBlockConfiguration"]["BlockPublicPolicy"]
    unlock.restore_stage("inc-test", "network")
    with pytest.raises(Exception) as err:
        s3.get_public_access_block(Bucket="customer-data")
    assert "NoSuchPublicAccessBlockConfiguration" in str(err.value)


def test_protected_accounts_are_never_contained(aws):
    inc = incident(users=[{"account": "999999999999", "user": "admin"}])
    out = tier2.contain(inc)
    assert out["items"] == [{"account": "999999999999", "skipped": "protected account"}]
    assert unlock.plan("inc-test")["stages"] == []


# ---------------------------------------------------------------- tier 3 + unlock
def test_tier3_quarantine_revokes_sessions_and_unlock_moves_back(aws, monkeypatch):
    org = boto3.client("organizations")
    org.create_organization(FeatureSet="ALL")
    root = org.list_roots()["Roots"][0]["Id"]
    org.create_organizational_unit(ParentId=root, Name="Quarantine")
    workloads = org.create_organizational_unit(ParentId=root, Name="Workloads")["OrganizationalUnit"]["Id"]
    member = org.create_account(AccountName="app", Email="app@example.com")["CreateAccountStatus"]["AccountId"]
    org.move_account(AccountId=member, SourceParentId=root, DestinationParentId=workloads)

    iam = boto3.client("iam")
    trust = json.dumps({"Version": "2012-10-17", "Statement": []})
    iam.create_role(RoleName="app", AssumeRolePolicyDocument=trust)
    for name in ("BreakGlass-IR", "BreakGlassContainmentRole"):
        iam.create_role(RoleName=name, Path="/breakglass/", AssumeRolePolicyDocument=trust)
    iam.create_role(RoleName="AWSSecurityIncidentResponseTriage", AssumeRolePolicyDocument=trust)
    # a look-alike of an exempt name is revoked like any other role
    iam.create_role(RoleName="AWSSecurityIncidentResponseBackdoor", AssumeRolePolicyDocument=trust)
    monkeypatch.setenv("EXEMPT_ROLE_PATTERNS", json.dumps(["AWSSecurityIncidentResponseTriage"]))

    inc = incident()
    inc["accounts"] = [member]
    out = tier3.lockdown(inc)
    assert out["status"] == "ok", out
    assert org.list_parents(ChildId=member)["Parents"][0]["Id"] != workloads
    assert iam.list_role_policies(RoleName="app")["PolicyNames"] == ["AWSRevokeOlderSessions"]
    backdoor = iam.list_role_policies(RoleName="AWSSecurityIncidentResponseBackdoor")["PolicyNames"]
    assert backdoor == ["AWSRevokeOlderSessions"]
    for exempt in ("BreakGlass-IR", "BreakGlassContainmentRole", "AWSSecurityIncidentResponseTriage"):
        assert iam.list_role_policies(RoleName=exempt)["PolicyNames"] == []

    assert unlock.plan("inc-test")["stages"] == ["organization"]
    unlock.restore_stage("inc-test", "organization")
    assert org.list_parents(ChildId=member)["Parents"][0]["Id"] == workloads


# ---------------------------------------------------------------- tier 1
def test_protect_kms_cancels_deletion_scheduled_after_first_sign(aws, monkeypatch):
    kms = boto3.client("kms", region_name="us-east-1")
    key = kms.create_key()["KeyMetadata"]["KeyId"]
    kms.schedule_key_deletion(KeyId=key, PendingWindowInDays=7)
    event = {"EventName": "ScheduleKeyDeletion", "CloudTrailEvent": json.dumps({"requestParameters": {"keyId": key}})}
    monkeypatch.setattr(tier1, "_lookup", lambda ct, start, limit, name="": [event] if name == "ScheduleKeyDeletion"
                        else [])
    out = tier1.protect_kms(incident())
    assert out["status"] == "ok" and out["summary"]["keys_restored"] == 1
    assert kms.describe_key(KeyId=key)["KeyMetadata"]["KeyState"] == "Enabled"


def test_open_case_builds_a_valid_security_ir_request(aws, monkeypatch):
    monkeypatch.setenv("CASE_PROVIDER", "security-ir")
    monkeypatch.setenv("CASE_WATCHERS", json.dumps([{"email": "soc@example.com", "name": "SOC"}]))
    sir = boto3.client("security-ir", region_name="us-east-1")
    stub = Stubber(sir)
    stub.add_response("create_case", {"caseId": "1234567890"}, {
        "clientToken": "inc-test", "resolverType": "AWS", "title": "[break-glass] inc-test", "description": ANY,
        "engagementType": "Security Incident", "reportedIncidentStartDate": ANY, "impactedAccounts": [ACCOUNT],
        "watchers": [{"email": "soc@example.com", "name": "SOC"}], "impactedAwsRegions": [{"region": "us-east-1"}],
        "threatActorIpAddresses": [{"ipAddress": "203.0.113.9"}],
    })
    stub.activate()
    monkeypatch.setattr(common, "local_client", lambda service, region=None: sir)
    inc = incident()
    inc["threat_ips"] = ["203.0.113.9"]
    out = tier1.open_case(inc)
    assert out["summary"]["case_id"] == "1234567890"
    assert common.Store().get_incident("inc-test")["case_id"] == "1234567890"
    stub.assert_no_pending_responses()


# ---------------------------------------------------------------- approvals
class FakeSfn:
    def __init__(self):
        self.calls = []

    def send_task_success(self, **kwargs):
        self.calls.append(("success", kwargs))

    def send_task_failure(self, **kwargs):
        self.calls.append(("failure", kwargs))


def api_event(caller, decision="approve", gate="tier3"):
    return {"requestContext": {"authorizer": {"iam": {"userArn": caller}}},
            "body": json.dumps({"incident_id": "inc-test", "gate": gate, "decision": decision, "comment": "ok"})}


@pytest.fixture()
def sfn(aws, monkeypatch):
    fake = FakeSfn()
    original = common.local_client
    monkeypatch.setattr(common, "local_client",
                        lambda service, region=None: fake if service == "stepfunctions" else original(service, region))
    incident()
    return fake


def test_two_person_approval(sfn):
    approvals.request({"incident_id": "inc-test", "gate": "tier3", "required": 2, "task_token": "tok"})
    alice = "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_Approver_abc/alice@example.com"
    bob = "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_Approver_abc/bob@example.com"
    assert approvals.api_handler(api_event(alice))["statusCode"] == 202
    assert approvals.api_handler(api_event(alice))["statusCode"] == 409  # same identity twice
    assert sfn.calls == []
    assert approvals.api_handler(api_event(bob))["statusCode"] == 200
    assert sfn.calls[0][0] == "success" and sfn.calls[0][1]["taskToken"] == "tok"
    assert approvals.api_handler(api_event("arn:aws:iam::123456789012:user/carol"))["statusCode"] == 409


def test_rejection_fails_the_task(sfn):
    approvals.request({"incident_id": "inc-test", "gate": "tier2", "required": 1, "task_token": "tok2"})
    resp = approvals.api_handler(api_event("arn:aws:iam::123456789012:user/carol", "reject", "tier2"))
    assert resp["statusCode"] == 200
    assert sfn.calls == [("failure", {"taskToken": "tok2", "error": "Rejected",
                                      "cause": "arn:aws:iam::123456789012:user/carol: ok"})]


def test_api_rejects_unsigned_and_malformed_requests(sfn):
    assert approvals.api_handler({"body": "{}"})["statusCode"] == 403
    bad = api_event("arn:aws:iam::123456789012:user/x")
    bad["body"] = json.dumps({"incident_id": "inc-test", "gate": "Tier3!", "decision": "approve"})
    assert approvals.api_handler(bad)["statusCode"] == 400
    assert approvals.api_handler(api_event("arn:aws:iam::123456789012:user/x", gate="unknown"))["statusCode"] == 404


def test_escalation_retries_then_expires(sfn):
    approvals.request({"incident_id": "inc-test", "gate": "tier2", "required": 1, "task_token": "tok"})
    assert approvals.escalate({"incident_id": "inc-test", "gate": "tier2"}) == {"retry": True, "attempt": 1}
    assert approvals.escalate({"incident_id": "inc-test", "gate": "tier2"}) == {"retry": True, "attempt": 2}
    assert approvals.escalate({"incident_id": "inc-test", "gate": "tier2"}) == {"retry": False, "attempt": 3}


def test_handler_routes_and_summarizes(aws):
    incident()
    assert handler.handler({"action": "summarize", "incident_id": "inc-test", "stage": "tier1",
                            "results": [{"name": "x", "status": "ok", "summary": {}}]}) == {"published": True}
    with pytest.raises(ValueError):
        handler.handler({"action": "nope"})


def test_approvals_belong_to_one_execution(sfn):
    alice = "arn:aws:iam::123456789012:user/alice"
    gate = {"incident_id": "inc-test", "gate": "unlock", "required": 2}
    approvals.request({**gate, "task_token": "t1", "execution_id": "exec-a"})
    approvals.api_handler(api_event(alice, gate="unlock"))
    # escalation re-request in the same execution keeps alice's approval
    approvals.request({**gate, "task_token": "t2", "execution_id": "exec-a"})
    assert approvals.api_handler(api_event(alice, gate="unlock"))["statusCode"] == 409
    approvals.api_handler(api_event("arn:aws:iam::123456789012:user/bob", gate="unlock"))
    assert sfn.calls[-1][1]["taskToken"] == "t2"
    # another execution (for example after exec-a was stopped) starts from zero
    approvals.request({**gate, "task_token": "t3", "execution_id": "exec-b"})
    assert approvals.api_handler(api_event(alice, gate="unlock"))["statusCode"] == 202


def test_same_person_counts_once():
    sso = "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_{}_0123456789abcdef/Alice@Example.com"
    assert approvals.person_of(sso.format("Admin")) == approvals.person_of(sso.format("Approver"))
    with pytest.raises(PermissionError):  # session names of ordinary roles are chosen by the caller
        approvals.person_of("arn:aws:sts::123456789012:assumed-role/BreakGlass-IR-Entry/bob")


def test_two_permission_sets_do_not_make_two_approvals(sfn):
    approvals.request({"incident_id": "inc-test", "gate": "tier3", "required": 2, "task_token": "tok",
                       "execution_id": "exec-a"})
    sso = "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_{}_0123456789abcdef/alice@example.com"
    assert approvals.api_handler(api_event(sso.format("Admin")))["statusCode"] == 202
    assert approvals.api_handler(api_event(sso.format("Approver")))["statusCode"] == 409
    assert sfn.calls == []


def test_rejection_after_timeout_is_not_lost(sfn, monkeypatch):
    from botocore.exceptions import ClientError
    gate = {"incident_id": "inc-test", "gate": "tier2", "required": 1, "execution_id": "exec-a"}
    approvals.request({**gate, "task_token": "expired"})

    def stale(**_kwargs):
        raise ClientError({"Error": {"Code": "TaskTimedOut", "Message": "x"}}, "SendTaskFailure")
    monkeypatch.setattr(sfn, "send_task_failure", stale)
    resp = approvals.api_handler(api_event("arn:aws:iam::123456789012:user/carol", "reject", "tier2"))
    assert resp["statusCode"] == 200
    with pytest.raises(approvals.Rejected):
        approvals.escalate({"incident_id": "inc-test", "gate": "tier2", "execution_id": "exec-a"})
    with pytest.raises(approvals.Rejected):
        approvals.request({**gate, "task_token": "new"})


def test_approval_after_timeout_continues_at_next_request(sfn, monkeypatch):
    from botocore.exceptions import ClientError
    gate = {"incident_id": "inc-test", "gate": "tier2", "required": 1, "execution_id": "exec-a"}
    approvals.request({**gate, "task_token": "expired"})
    real = sfn.send_task_success

    def stale(**_kwargs):
        raise ClientError({"Error": {"Code": "TaskTimedOut", "Message": "x"}}, "SendTaskSuccess")
    monkeypatch.setattr(sfn, "send_task_success", stale)
    assert approvals.api_handler(api_event("arn:aws:iam::123456789012:user/carol", gate="tier2"))["statusCode"] == 202
    monkeypatch.setattr(sfn, "send_task_success", real)
    assert approvals.request({**gate, "task_token": "fresh"}) == {"requested": False, "already_approved": True}
    assert sfn.calls[-1] == ("success", {"taskToken": "fresh", "output": ANY})
    approvals.require_approved("inc-test", "tier2", "exec-a")


def test_disruptive_actions_need_an_approved_gate(aws):
    incident(users=[{"account": ACCOUNT, "user": "test"}])
    with pytest.raises(approvals.NotApproved):
        handler.handler({"action": "tier2", "incident_id": "inc-test", "execution_id": "exec-a"})
    with pytest.raises(approvals.NotApproved):
        handler.handler({"action": "unlock_stage", "incident_id": "inc-test", "stage": "iam", "execution_id": "x"})


def test_payload_cannot_add_targets(aws, monkeypatch):
    incident()
    seen = {}
    monkeypatch.setattr(tier2, "contain", lambda inc: seen.setdefault("incident", inc))
    monkeypatch.setattr(approvals, "require_approved", lambda *a: None)
    handler.handler({"action": "tier2", "execution_id": "x",
                     "incident": {"incident_id": "inc-test", "targets": {"users": [{"account": "1", "user": "x"}]}}})
    assert seen["incident"]["targets"]["users"] == []


def test_tier2_rerun_keeps_the_original_and_unlock_restores_once(aws):
    iam = boto3.client("iam")
    iam.create_user(UserName="test")
    s3 = boto3.client("s3")
    s3.create_bucket(Bucket="customer-data")
    inc = incident(users=[{"account": ACCOUNT, "user": "test"}],
                   buckets=[{"account": ACCOUNT, "bucket": "customer-data"}])
    tier2.contain(inc)
    second = tier2.contain(inc)  # an escalation re-runs Tier 2
    assert all(i.get("skipped") == "already contained in this incident" for i in second["items"])
    unlock.restore_stage("inc-test", "iam")
    unlock.restore_stage("inc-test", "network")
    assert iam.list_user_policies(UserName="test")["PolicyNames"] == []
    with pytest.raises(s3.exceptions.ClientError, match="NoSuchPublicAccessBlockConfiguration"):
        s3.get_public_access_block(Bucket="customer-data")
    # a retried restore finds nothing left to do
    assert unlock.restore_stage("inc-test", "iam")["summary"]["restored"] == 0


def test_targets_must_belong_to_incident_accounts(aws):
    with pytest.raises(ValueError):
        normalize.normalize({"input": {"accounts": [ACCOUNT], "requested_tier": 2,
                                       "targets": {"users": [{"account": "210987654321", "user": "u"}]}}},
                            common.Store())


def test_free_text_is_one_line(aws):
    out = normalize.normalize({"input": {"accounts": [ACCOUNT], "requested_by": "eve\nApprove:\n  rm -rf",
                                         "description": "x" * 5000}}, common.Store())
    assert "\n" not in out["requested_by"] and len(out["description"]) == 1000


def test_normalize_retry_in_same_execution_is_not_a_duplicate(aws):
    event = {"input": guardduty_event("f-retry"), "execution": "exec-1"}
    first = normalize.normalize(event, common.Store())
    again = normalize.normalize(event, common.Store())
    assert again["duplicate"] is False and again["incident_id"] == first["incident_id"]
    other = normalize.normalize({"input": guardduty_event("f-retry"), "execution": "exec-2"}, common.Store())
    assert other["duplicate"] is True
