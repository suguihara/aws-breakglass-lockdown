"""Test fixtures: moto-backed AWS, with cross-account sessions replaced by the local mocked session."""
import os
import sys

import boto3
import pytest
from moto import mock_aws

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "lambda"))

ACCOUNT = "123456789012"  # moto's default account

ENV = {
    "AWS_REGION": "us-east-1",
    "AWS_DEFAULT_REGION": "us-east-1",
    "AWS_ACCESS_KEY_ID": "testing",
    "AWS_SECRET_ACCESS_KEY": "testing",
    "TABLE_NAME": "breakglass-test",
    "EVIDENCE_BUCKET": "breakglass-evidence-test",
    "TOPIC_ARN": "",
    "ESCALATION_TOPIC_ARN": "",
    "CONTAINMENT_ROLE_NAME": "BreakGlassContainmentRole",
    "BREAKGLASS_ROLE_NAME": "BreakGlass-IR",
    "QUARANTINE_OU_NAME": "Quarantine",
    "PROTECTED_ACCOUNTS": "999999999999",
    "CASE_PROVIDER": "none",
    "MAX_ESCALATIONS": "2",
}


@pytest.fixture()
def aws(monkeypatch):
    for key, value in ENV.items():
        monkeypatch.setenv(key, value)
    with mock_aws():
        ddb = boto3.client("dynamodb", region_name="us-east-1")
        ddb.create_table(
            TableName=ENV["TABLE_NAME"], BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[{"AttributeName": "incident_id", "AttributeType": "S"},
                                  {"AttributeName": "item", "AttributeType": "S"}],
            KeySchema=[{"AttributeName": "incident_id", "KeyType": "HASH"},
                       {"AttributeName": "item", "KeyType": "RANGE"}],
        )
        boto3.client("s3", region_name="us-east-1").create_bucket(Bucket=ENV["EVIDENCE_BUCKET"])
        topic = boto3.client("sns", region_name="us-east-1").create_topic(Name="breakglass")["TopicArn"]
        monkeypatch.setenv("TOPIC_ARN", topic)
        monkeypatch.setenv("ESCALATION_TOPIC_ARN", topic)

        from breakglass import common
        local = boto3.Session(region_name="us-east-1")
        monkeypatch.setattr(common, "member_session", lambda account, incident_id="": local)
        monkeypatch.setattr(common, "org_session", lambda incident_id="": local)
        yield local
