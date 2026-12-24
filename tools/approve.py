#!/usr/bin/env python3
"""Approve or reject a break-glass gate with your own AWS credentials (SigV4-signed request).

  python3 tools/approve.py --api https://abc123.execute-api.us-east-1.amazonaws.com/approvals \
      --incident inc-20261223-101500-a1b2 --gate tier2 --decision approve

Uses the default credential chain (AWS_PROFILE, IAM Identity Center sessions, ...). Your identity needs
the approver policy from the security module. Requires boto3.
"""
import argparse
import json
import re
import sys
import urllib.error
import urllib.request

import boto3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--api", required=True, help="approval_api_url output of the security module")
    parser.add_argument("--incident", required=True, help="incident ID from the notification")
    parser.add_argument("--gate", required=True, help="gate from the notification, for example tier2 or unlock-network")
    parser.add_argument("--decision", required=True, choices=["approve", "reject"])
    parser.add_argument("--comment", default="", help="reason, recommended for a rejection")
    parser.add_argument("--profile", help="AWS CLI profile to sign with")
    args = parser.parse_args()

    match = re.match(r"^https://[^/]+\.execute-api\.([a-z0-9-]+)\.amazonaws\.com(\.cn)?/", args.api)
    if not match:
        print("--api must be an execute-api URL", file=sys.stderr)
        return 2
    region = match.group(1)

    session = boto3.Session(profile_name=args.profile)
    credentials = session.get_credentials()
    if credentials is None:
        print("no AWS credentials found", file=sys.stderr)
        return 2
    identity = session.client("sts", region_name=region).get_caller_identity()["Arn"]

    body = json.dumps({"incident_id": args.incident, "gate": args.gate, "decision": args.decision,
                       "comment": args.comment})
    request = AWSRequest(method="POST", url=args.api, data=body, headers={"content-type": "application/json"})
    SigV4Auth(credentials.get_frozen_credentials(), "execute-api", region).add_auth(request)

    http = urllib.request.Request(args.api, data=body.encode(), headers=dict(request.headers.items()), method="POST")
    try:
        with urllib.request.urlopen(http, timeout=30) as response:  # noqa: S310 - URL checked above
            status, text = response.status, response.read().decode()
    except urllib.error.HTTPError as err:
        status, text = err.code, err.read().decode()

    print(f"signed as {identity}")
    print(f"HTTP {status}: {text}")
    return 0 if status in (200, 202) else 1


if __name__ == "__main__":
    sys.exit(main())
