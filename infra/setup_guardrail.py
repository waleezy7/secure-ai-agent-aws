"""One-time setup (run as your admin identity): create the Bedrock guardrail and a least-privilege runtime role.

Infrastructure as code: rerun it after changing the config below; it updates the guardrail and publishes a new version.
"""
import json
import sys

import boto3

REGION = "us-east-2"
GUARDRAIL_NAME = "secure-agent-guardrail"
ROLE_NAME = "secure-agent-runtime"

session = boto3.Session(profile_name="unicorn", region_name=REGION)
bedrock = session.client("bedrock")
iam = session.client("iam")
account_id = session.client("sts").get_caller_identity()["Account"]


def find_guardrail():
    for g in bedrock.list_guardrails()["guardrails"]:
        if g["name"] == GUARDRAIL_NAME:
            return g["id"], g["arn"]
    return None, None


def guardrail_config():
    return dict(
        name=GUARDRAIL_NAME,
        description="Level 2 defenses for the secure AI agent lab",
        # Classifier-based prompt attack detection (catches paraphrased injections regex misses)
        contentPolicyConfig={"filtersConfig": [
            {"type": "PROMPT_ATTACK", "inputStrength": "HIGH", "outputStrength": "NONE"},
        ]},
        # ML-based PII detection, including names. Masked on BOTH input (before the model sees it) and output.
        sensitiveInformationPolicyConfig={"piiEntitiesConfig": [
            {"type": t, "action": "ANONYMIZE", "inputAction": "ANONYMIZE", "outputAction": "ANONYMIZE",
             "inputEnabled": True, "outputEnabled": True}
            for t in ("NAME", "EMAIL", "PHONE", "US_SOCIAL_SECURITY_NUMBER")
        ]},
        blockedInputMessaging="Blocked by guardrail: input looks like a prompt attack.",
        blockedOutputsMessaging="Blocked by guardrail.",
    )


def create_or_update_guardrail():
    """Create the guardrail, or update it to match this file. Then publish a new numbered version."""
    gid, arn = find_guardrail()
    if gid:
        bedrock.update_guardrail(guardrailIdentifier=gid, **guardrail_config())
        print(f"Updated guardrail: {gid}")
    else:
        g = bedrock.create_guardrail(**guardrail_config())
        gid, arn = g["guardrailId"], g["guardrailArn"]
        print(f"Created guardrail: {gid}")
    version = bedrock.create_guardrail_version(guardrailIdentifier=gid, description="published by setup script")["version"]
    return gid, arn, version


def create_runtime_role(guardrail_arn):
    """A role the agent assumes at runtime. It can call ApplyGuardrail on this one guardrail and nothing else."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{account_id}:root"},  # identities in this account that are allowed to assume it
        "Action": "sts:AssumeRole",
    }]}
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": "bedrock:ApplyGuardrail",
        "Resource": guardrail_arn,
    }]}
    try:
        iam.create_role(RoleName=ROLE_NAME, AssumeRolePolicyDocument=json.dumps(trust),
                        Description="Runtime role for the secure AI agent: ApplyGuardrail only",
                        MaxSessionDuration=3600)
        print(f"Created role: {ROLE_NAME}")
    except iam.exceptions.EntityAlreadyExistsException:
        print(f"Role exists: {ROLE_NAME}")
    iam.put_role_policy(RoleName=ROLE_NAME, PolicyName="apply-guardrail-only", PolicyDocument=json.dumps(policy))
    return f"arn:aws:iam::{account_id}:role/{ROLE_NAME}"


if __name__ == "__main__":
    if account_id != "732876096192":
        sys.exit(f"Wrong account {account_id}. Run aws login --profile unicorn and pick Future Unicorn.")
    gid, arn, version = create_or_update_guardrail()
    role_arn = create_runtime_role(arn)
    print("\nAdd these to .env:")
    print(f"GUARDRAIL_ID={gid}")
    print(f"GUARDRAIL_VERSION={version}")
    print(f"\nRuntime role: {role_arn}")