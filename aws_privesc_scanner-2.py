#!/usr/bin/env python3
"""
aws_privesc_scanner.py — AWS IAM Privilege Escalation Scanner
Author : Callmezaddy
Purpose: Enumerate AWS privilege escalation paths via direct API calls.
         Converts + significantly improves the Nuclei YAML template set.

Improvements over the YAML templates:
  - Native SigV4 request signing (no external auth header needed)
  - Auto-routing: detects principal type (user/role/assumed-role) and adapts
  - Concurrent multi-module scanning via ThreadPoolExecutor
  - Full SimulatePrincipalPolicy sweep with per-action verdict table
  - Structured JSON + human-readable terminal output
  - IMDS probing (IMDSv1 + IMDSv2) with credential surface detection
  - Escalation path graph: shows which combo of permissions = full compromise
  - CloudTrail detection guidance per confirmed finding
  - --dry-run mode: enumerate without any write-side-effect API calls
  - Credential input: env vars, ~/.aws/credentials, or explicit flags
  - Exit codes for pipeline integration (0=clean, 1=findings, 2=error)

Usage:
  # Use current env/profile credentials
  python3 aws_privesc_scanner.py

  # Explicit credentials
  python3 aws_privesc_scanner.py \
      --access-key AKIA... --secret-key ... --session-token ...

  # Targeted scans
  python3 aws_privesc_scanner.py --modules enum,createpolicy,passrole-lambda

  # JSON output for pipeline
  python3 aws_privesc_scanner.py --json --output findings.json

  # Dry-run (no writes)
  python3 aws_privesc_scanner.py --dry-run

Requirements:
  pip install boto3 botocore requests rich
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import sys
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any, Optional

import boto3
import botocore.session
import requests
from botocore.credentials import RefreshableCredentials
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich import box

# ─────────────────────────────────────────────────────────────────────────────
# Constants
# ─────────────────────────────────────────────────────────────────────────────

VERSION = "1.0.0"
BANNER = f"""
╔══════════════════════════════════════════════════════╗
║   AWS IAM Privilege Escalation Scanner v{VERSION}      ║
║   Author: Callmezaddy                                ║
║   For authorized assessments only                    ║
╚══════════════════════════════════════════════════════╝
"""

# High-impact actions checked by SimulatePrincipalPolicy
PRIVESC_ACTIONS = [
    "iam:CreateUser",
    "iam:CreatePolicy",
    "iam:CreatePolicyVersion",
    "iam:SetDefaultPolicyVersion",
    "iam:AttachUserPolicy",
    "iam:AttachRolePolicy",
    "iam:AttachGroupPolicy",
    "iam:PutUserPolicy",
    "iam:PutRolePolicy",
    "iam:PutGroupPolicy",
    "iam:AddUserToGroup",
    "iam:CreateLoginProfile",
    "iam:UpdateLoginProfile",
    "iam:UpdateAssumeRolePolicy",
    "iam:PassRole",
    "iam:CreateAccessKey",
    "lambda:CreateFunction",
    "lambda:InvokeFunction",
    "lambda:UpdateFunctionCode",
    "ec2:RunInstances",
    "cloudformation:CreateStack",
    "cloudformation:UpdateStack",
    "sts:AssumeRole",
    "secretsmanager:GetSecretValue",
    "ssm:GetParameter",
    "ssm:GetParameters",
    "ssm:StartSession",
]

# Known escalation paths: {path_name: [required_actions]}
ESCALATION_PATHS = {
    "CreatePolicy+AttachUserPolicy": ["iam:CreatePolicy", "iam:AttachUserPolicy"],
    "CreatePolicyVersion": ["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"],
    "AttachUserPolicy (direct)": ["iam:AttachUserPolicy"],
    "PutUserPolicy": ["iam:PutUserPolicy"],
    "CreateLoginProfile": ["iam:CreateLoginProfile"],
    "UpdateLoginProfile": ["iam:UpdateLoginProfile"],
    "CreateAccessKey": ["iam:CreateAccessKey"],
    "AddUserToGroup": ["iam:AddUserToGroup"],
    "UpdateAssumeRolePolicy+AssumeRole": ["iam:UpdateAssumeRolePolicy", "sts:AssumeRole"],
    "PassRole+EC2": ["iam:PassRole", "ec2:RunInstances"],
    "PassRole+Lambda": ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"],
    "PassRole+CloudFormation": ["iam:PassRole", "cloudformation:CreateStack"],
    "PassRole+LambdaUpdateCode": ["iam:PassRole", "lambda:UpdateFunctionCode"],
    "SecretsManager exfil": ["secretsmanager:GetSecretValue"],
    "SSM Parameter Store exfil": ["ssm:GetParameter"],
    "SSM Session (RCE)": ["ssm:StartSession"],
}

# CloudTrail events to alert on per path
CLOUDTRAIL_MAP = {
    "CreatePolicy+AttachUserPolicy": ["CreatePolicy", "AttachUserPolicy"],
    "CreatePolicyVersion": ["CreatePolicyVersion", "SetDefaultPolicyVersion"],
    "AttachUserPolicy (direct)": ["AttachUserPolicy"],
    "PutUserPolicy": ["PutUserPolicy"],
    "CreateLoginProfile": ["CreateLoginProfile"],
    "UpdateLoginProfile": ["UpdateLoginProfile"],
    "CreateAccessKey": ["CreateAccessKey"],
    "AddUserToGroup": ["AddUserToGroup"],
    "UpdateAssumeRolePolicy+AssumeRole": ["UpdateAssumeRolePolicy", "AssumeRole"],
    "PassRole+EC2": ["AssumeRole (with PassRole context)", "RunInstances"],
    "PassRole+Lambda": ["CreateFunction20150331", "InvokeFunction"],
    "PassRole+CloudFormation": ["CreateStack"],
    "PassRole+LambdaUpdateCode": ["UpdateFunctionCode20150331"],
    "SecretsManager exfil": ["GetSecretValue"],
    "SSM Parameter Store exfil": ["GetParameter", "GetParameters"],
    "SSM Session (RCE)": ["StartSession"],
}

SEVERITY_COLOR = {
    "CRITICAL": "bold red",
    "HIGH": "bold yellow",
    "MEDIUM": "yellow",
    "LOW": "cyan",
    "INFO": "dim",
}

console = Console()

# ─────────────────────────────────────────────────────────────────────────────
# Data models
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class Identity:
    user_id: str = ""
    account_id: str = ""
    arn: str = ""
    principal_type: str = ""   # user | role | assumed-role
    principal_name: str = ""
    session_name: str = ""     # for assumed-role only

@dataclass
class Finding:
    module: str
    severity: str
    title: str
    description: str
    evidence: dict[str, Any] = field(default_factory=dict)
    cloudtrail_events: list[str] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

@dataclass
class ScanResult:
    identity: Optional[Identity] = None
    allowed_actions: list[str] = field(default_factory=list)
    confirmed_paths: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    scan_duration_s: float = 0.0

# ─────────────────────────────────────────────────────────────────────────────
# AWS SigV4 signing
# ─────────────────────────────────────────────────────────────────────────────

def _sign(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

def _get_signature_key(secret: str, date_stamp: str, region: str, service: str) -> bytes:
    k_date = _sign(("AWS4" + secret).encode("utf-8"), date_stamp)
    k_region = _sign(k_date, region)
    k_service = _sign(k_region, service)
    return _sign(k_service, "aws4_request")

def sigv4_post(
    url: str,
    body: str,
    credentials: dict,
    service: str,
    region: str,
    timeout: int = 10,
) -> requests.Response:
    """Sign and POST an AWS API request with SigV4."""
    parsed = urllib.parse.urlparse(url)
    host = parsed.netloc
    uri = parsed.path or "/"

    now = datetime.now(timezone.utc)
    amzdate = now.strftime("%Y%m%dT%H%M%SZ")
    datestamp = now.strftime("%Y%m%d")

    headers_to_sign = {
        "content-type": "application/x-www-form-urlencoded",
        "host": host,
        "x-amz-date": amzdate,
    }
    if credentials.get("session_token"):
        headers_to_sign["x-amz-security-token"] = credentials["session_token"]

    signed_headers = ";".join(sorted(headers_to_sign.keys()))
    body_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()

    canonical_headers = "".join(
        f"{k}:{v}\n" for k, v in sorted(headers_to_sign.items())
    )
    canonical_request = "\n".join([
        "POST", uri, "",
        canonical_headers,
        signed_headers,
        body_hash,
    ])

    credential_scope = f"{datestamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join([
        "AWS4-HMAC-SHA256", amzdate, credential_scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])

    signing_key = _get_signature_key(credentials["secret_key"], datestamp, region, service)
    signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    authorization = (
        f"AWS4-HMAC-SHA256 Credential={credentials['access_key']}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )

    final_headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Amz-Date": amzdate,
        "Authorization": authorization,
    }
    if credentials.get("session_token"):
        final_headers["X-Amz-Security-Token"] = credentials["session_token"]

    return requests.post(url, data=body, headers=final_headers, timeout=timeout)

# ─────────────────────────────────────────────────────────────────────────────
# XML helpers
# ─────────────────────────────────────────────────────────────────────────────

def _extract(pattern: str, text: str, group: int = 1) -> str:
    m = re.search(pattern, text)
    return m.group(group) if m else ""

def _extract_all(pattern: str, text: str, group: int = 1) -> list[str]:
    return re.findall(pattern, text) if re.search(pattern, text) else []

def _is_denied(body: str) -> bool:
    return any(kw in body for kw in [
        "AccessDenied", "NoSuchEntity", "InvalidClientTokenId",
        "ExpiredTokenException", "AuthFailure", "AccessDeniedException",
    ])

# ─────────────────────────────────────────────────────────────────────────────
# Credential loading
# ─────────────────────────────────────────────────────────────────────────────

def load_credentials(args: argparse.Namespace) -> dict:
    """Load credentials: explicit flags > env vars > boto3 chain."""
    if args.access_key and args.secret_key:
        console.print("[dim]Using explicit credentials from flags[/dim]")
        return {
            "access_key": args.access_key,
            "secret_key": args.secret_key,
            "session_token": args.session_token or "",
        }

    # Try boto3 credential chain (env, ~/.aws, EC2 IMDS, ECS, etc.)
    session = boto3.Session(profile_name=getattr(args, "profile", None))
    creds = session.get_credentials()
    if not creds:
        console.print("[bold red]No AWS credentials found.[/bold red]")
        sys.exit(2)

    creds = creds.resolve()
    resolved = {
        "access_key": creds.access_key,
        "secret_key": creds.secret_key,
        "session_token": creds.token or "",
    }
    console.print(f"[dim]Credentials loaded via boto3 chain "
                  f"(key prefix: {resolved['access_key'][:8]}...)[/dim]")
    return resolved

# ─────────────────────────────────────────────────────────────────────────────
# Module: Identity enumeration
# ─────────────────────────────────────────────────────────────────────────────

def module_identity(creds: dict, region: str = "us-east-1") -> tuple[Identity, list[Finding]]:
    """
    Stage 1: GetCallerIdentity (always succeeds with valid creds).
    Stage 2: ListAttachedPolicies for the resolved principal.
    """
    findings: list[Finding] = []
    identity = Identity()

    # GetCallerIdentity
    body = "Action=GetCallerIdentity&Version=2011-06-15"
    try:
        resp = sigv4_post(
            "https://sts.amazonaws.com/", body, creds, "sts", region
        )
    except requests.RequestException as e:
        return identity, [Finding("identity", "HIGH", "STS unreachable", str(e))]

    if resp.status_code != 200:
        return identity, [Finding("identity", "HIGH", "GetCallerIdentity failed",
                                  f"HTTP {resp.status_code}: {resp.text[:300]}")]

    identity.account_id = _extract(r"<Account>([0-9]{12})</Account>", resp.text)
    identity.user_id    = _extract(r"<UserId>([A-Z0-9:a-z@.+_-]+)</UserId>", resp.text)
    identity.arn        = _extract(r"<Arn>(arn:aws:[^<]+)</Arn>", resp.text)

    if ":user/" in identity.arn:
        identity.principal_type = "user"
        identity.principal_name = identity.arn.split(":user/")[-1]
    elif ":assumed-role/" in identity.arn:
        identity.principal_type = "assumed-role"
        parts = identity.arn.split(":assumed-role/")[-1].split("/")
        identity.principal_name = parts[0]
        identity.session_name   = parts[1] if len(parts) > 1 else ""
    elif ":role/" in identity.arn:
        identity.principal_type = "role"
        identity.principal_name = identity.arn.split(":role/")[-1]

    findings.append(Finding(
        module="identity",
        severity="INFO",
        title="Caller Identity Resolved",
        description=f"Valid credentials for {identity.arn}",
        evidence=asdict(identity),
        cloudtrail_events=["GetCallerIdentity"],
    ))
    return identity, findings

# ─────────────────────────────────────────────────────────────────────────────
# Module: SimulatePrincipalPolicy — full action sweep
# ─────────────────────────────────────────────────────────────────────────────

def module_simulate(
    creds: dict,
    identity: Identity,
    region: str = "us-east-1",
) -> tuple[list[str], list[Finding]]:
    """
    Calls iam:SimulatePrincipalPolicy for all PRIVESC_ACTIONS.
    Returns list of allowed action names + findings.
    """
    findings: list[Finding] = []

    if not identity.arn:
        return [], [Finding("simulate", "HIGH", "No caller ARN", "Identity module must run first.")]

    action_params = "&".join(
        f"ActionNames.member.{i+1}={urllib.parse.quote(a)}"
        for i, a in enumerate(PRIVESC_ACTIONS)
    )
    body = (
        f"Action=SimulatePrincipalPolicy"
        f"&PolicySourceArn={urllib.parse.quote(identity.arn)}"
        f"&{action_params}"
        f"&ResourceArns.member.1=*"
        f"&Version=2010-05-08"
    )

    try:
        resp = sigv4_post("https://iam.amazonaws.com/", body, creds, "iam", region)
    except requests.RequestException as e:
        return [], [Finding("simulate", "HIGH", "SimulatePrincipalPolicy unreachable", str(e))]

    if resp.status_code == 403 or "AccessDenied" in resp.text:
        findings.append(Finding(
            "simulate", "LOW",
            "SimulatePrincipalPolicy denied",
            "Caller lacks iam:SimulatePrincipalPolicy — falling back to direct API probing.",
        ))
        return [], findings

    # Parse paired action/decision from XML
    actions  = _extract_all(r"<EvalActionName>([^<]+)</EvalActionName>", resp.text)
    decisions = _extract_all(r"<EvalDecision>([^<]+)</EvalDecision>", resp.text)

    allowed: list[str] = []
    denied:  list[str] = []
    for action, decision in zip(actions, decisions):
        if decision == "allowed":
            allowed.append(action)
        else:
            denied.append(action)

    if allowed:
        findings.append(Finding(
            module="simulate",
            severity="HIGH",
            title=f"SimulatePrincipalPolicy: {len(allowed)} high-impact actions allowed",
            description=(
                f"Principal {identity.arn} has {len(allowed)}/{len(PRIVESC_ACTIONS)} "
                f"privilege-escalation-relevant actions allowed."
            ),
            evidence={"allowed": allowed, "denied": denied},
            cloudtrail_events=["SimulatePrincipalPolicy"],
        ))

    return allowed, findings

# ─────────────────────────────────────────────────────────────────────────────
# Module: Escalation path matching
# ─────────────────────────────────────────────────────────────────────────────

def module_path_analysis(
    allowed_actions: list[str],
    identity: Identity,
) -> tuple[list[str], list[Finding]]:
    """Cross-reference allowed actions against known escalation paths."""
    findings: list[Finding] = []
    confirmed_paths: list[str] = []

    allowed_set = {a.lower() for a in allowed_actions}

    for path_name, required in ESCALATION_PATHS.items():
        required_lower = {r.lower() for r in required}
        if required_lower.issubset(allowed_set):
            confirmed_paths.append(path_name)

            # Determine severity by path impact
            if any(k in path_name for k in ["PassRole", "CreatePolicy", "PutUserPolicy",
                                             "AttachUserPolicy", "UpdateAssumeRole"]):
                severity = "CRITICAL"
            elif any(k in path_name for k in ["CreateLoginProfile", "CreateAccessKey",
                                               "UpdateLoginProfile"]):
                severity = "HIGH"
            else:
                severity = "MEDIUM"

            findings.append(Finding(
                module="path_analysis",
                severity=severity,
                title=f"Escalation Path Confirmed: {path_name}",
                description=(
                    f"Principal {identity.arn} can execute the '{path_name}' "
                    f"escalation path using: {', '.join(required)}"
                ),
                evidence={
                    "path": path_name,
                    "required_actions": required,
                    "principal": identity.arn,
                },
                cloudtrail_events=CLOUDTRAIL_MAP.get(path_name, []),
            ))

    return confirmed_paths, findings

# ─────────────────────────────────────────────────────────────────────────────
# Module: CreatePolicy + AttachUserPolicy (write probe, skipped in dry-run)
# ─────────────────────────────────────────────────────────────────────────────

def module_createpolicy(
    creds: dict,
    identity: Identity,
    dry_run: bool = True,
    region: str = "us-east-1",
) -> list[Finding]:
    findings: list[Finding] = []

    if dry_run:
        findings.append(Finding(
            "createpolicy", "INFO",
            "CreatePolicy probe skipped (dry-run mode)",
            "Re-run without --dry-run to attempt live CreatePolicy probe.",
        ))
        return findings

    canary = f"NucleiPrivEscCanary-{int(time.time())}"
    policy_doc = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
    })
    body = (
        f"Action=CreatePolicy"
        f"&PolicyName={urllib.parse.quote(canary)}"
        f"&PolicyDocument={urllib.parse.quote(policy_doc)}"
        f"&Version=2010-05-08"
    )

    try:
        resp = sigv4_post("https://iam.amazonaws.com/", body, creds, "iam", region)
    except requests.RequestException as e:
        return [Finding("createpolicy", "HIGH", "CreatePolicy request failed", str(e))]

    if resp.status_code == 200 and "<CreatePolicyResponse" in resp.text:
        policy_arn = _extract(r"(arn:aws:iam::[0-9]{12}:policy/[^<\s]+)", resp.text)
        findings.append(Finding(
            module="createpolicy",
            severity="CRITICAL",
            title="iam:CreatePolicy — CONFIRMED (write succeeded)",
            description=(
                f"Successfully created a wildcard IAM policy as {identity.arn}. "
                f"Policy ARN: {policy_arn}. THIS POLICY MUST BE DELETED IMMEDIATELY."
            ),
            evidence={"policy_arn": policy_arn, "canary_name": canary},
            cloudtrail_events=["CreatePolicy"],
        ))
    elif _is_denied(resp.text):
        findings.append(Finding(
            "createpolicy", "INFO",
            "iam:CreatePolicy denied (not exploitable)",
            "AccessDenied on CreatePolicy — path not available.",
        ))
    else:
        findings.append(Finding(
            "createpolicy", "LOW",
            f"CreatePolicy unexpected response (HTTP {resp.status_code})",
            resp.text[:300],
        ))

    return findings

# ─────────────────────────────────────────────────────────────────────────────
# Module: IMDS probe (IMDSv1 + IMDSv2)
# ─────────────────────────────────────────────────────────────────────────────

def module_imds(timeout: int = 3) -> list[Finding]:
    """
    Probe IMDS directly. Only useful from within AWS or via SSRF chain.
    Returns findings if credentials are retrievable.
    """
    findings: list[Finding] = []
    base = "http://169.254.169.254"

    # ── IMDSv1 ──
    try:
        r = requests.get(
            f"{base}/latest/meta-data/iam/security-credentials/",
            timeout=timeout,
        )
        if r.status_code == 200 and r.text.strip():
            role_name = r.text.strip().split("\n")[0].strip()

            # Fetch creds for the discovered role
            creds_resp = requests.get(
                f"{base}/latest/meta-data/iam/security-credentials/{role_name}",
                timeout=timeout,
            )
            if creds_resp.status_code == 200 and '"AccessKeyId"' in creds_resp.text:
                access_key = _extract(r'"AccessKeyId"\s*:\s*"(ASIA[A-Z0-9]{16})"', creds_resp.text)
                expiration = _extract(r'"Expiration"\s*:\s*"([^"]+)"', creds_resp.text)
                findings.append(Finding(
                    module="imds",
                    severity="CRITICAL",
                    title=f"IMDSv1 Credential Exposure — Role: {role_name}",
                    description=(
                        f"IMDSv1 is enabled and credentials are accessible. "
                        f"Role '{role_name}' temporary credentials retrieved."
                    ),
                    evidence={
                        "role_name": role_name,
                        "access_key_id": access_key,
                        "access_key_prefix": access_key[:8] + "..." if access_key else "",
                        "expiration": expiration,
                        "imds_version": "v1",
                        "endpoint": f"{base}/latest/meta-data/iam/security-credentials/{role_name}",
                    },
                    cloudtrail_events=["(no CloudTrail event — IMDS is local only)"],
                ))
    except requests.RequestException:
        pass  # Not on EC2 or IMDS not reachable

    # ── IMDSv2 ──
    try:
        token_resp = requests.put(
            f"{base}/latest/api/token",
            headers={"X-aws-ec2-metadata-token-ttl-seconds": "21600"},
            timeout=timeout,
        )
        if token_resp.status_code == 200:
            token = token_resp.text.strip()
            r2 = requests.get(
                f"{base}/latest/meta-data/iam/security-credentials/",
                headers={"X-aws-ec2-metadata-token": token},
                timeout=timeout,
            )
            if r2.status_code == 200 and r2.text.strip():
                role_name = r2.text.strip().split("\n")[0].strip()
                findings.append(Finding(
                    module="imds",
                    severity="HIGH",
                    title=f"IMDSv2 Accessible — Role: {role_name}",
                    description=(
                        f"IMDSv2 endpoint reachable. Role '{role_name}' credentials "
                        f"accessible via token-authenticated requests. "
                        f"IMDSv2 mitigates SSRF-based theft but confirms instance has an IAM role."
                    ),
                    evidence={
                        "role_name": role_name,
                        "imds_version": "v2",
                        "token_prefix": token[:8] + "...",
                    },
                    cloudtrail_events=["(no CloudTrail event — IMDS is local only)"],
                ))
    except requests.RequestException:
        pass

    if not findings:
        findings.append(Finding(
            "imds", "INFO",
            "IMDS not reachable",
            "169.254.169.254 is not accessible from this host.",
        ))

    return findings

# ─────────────────────────────────────────────────────────────────────────────
# Module: PassRole enumeration
# ─────────────────────────────────────────────────────────────────────────────

def module_passrole(
    creds: dict,
    identity: Identity,
    region: str = "us-east-1",
) -> list[Finding]:
    """
    Enumerate roles and instance profiles that could be abused via PassRole.
    Flags roles with AdminAccess or PowerUserAccess attached.
    """
    findings: list[Finding] = []

    # ListRoles
    body = "Action=ListRoles&MaxItems=100&Version=2010-05-08"
    try:
        resp = sigv4_post("https://iam.amazonaws.com/", body, creds, "iam", region)
    except requests.RequestException as e:
        return [Finding("passrole", "HIGH", "ListRoles failed", str(e))]

    if _is_denied(resp.text):
        return [Finding("passrole", "INFO", "iam:ListRoles denied", "Cannot enumerate roles.")]

    role_names = _extract_all(r"<RoleName>([^<]+)</RoleName>", resp.text)
    role_arns  = _extract_all(r"(arn:aws:iam::[0-9]{12}:role/[^<\s]+)", resp.text)

    high_value: list[dict] = []

    for role_name in role_names[:30]:  # cap at 30 to avoid rate limiting
        pol_body = (
            f"Action=ListAttachedRolePolicies"
            f"&RoleName={urllib.parse.quote(role_name)}"
            f"&Version=2010-05-08"
        )
        try:
            pol_resp = sigv4_post("https://iam.amazonaws.com/", pol_body, creds, "iam", region)
            time.sleep(0.05)  # light rate limit respect
        except requests.RequestException:
            continue

        if _is_denied(pol_resp.text):
            continue

        policy_names = _extract_all(r"<PolicyName>([^<]+)</PolicyName>", pol_resp.text)
        policy_arns  = _extract_all(r"<PolicyArn>(arn:aws:iam::[^<]+)</PolicyArn>", pol_resp.text)

        admin_policies = [
            p for p in policy_names
            if any(kw in p for kw in ["AdministratorAccess", "PowerUserAccess", "IAMFullAccess"])
        ]

        if admin_policies:
            high_value.append({
                "role_name": role_name,
                "admin_policies": admin_policies,
                "all_policy_arns": policy_arns,
            })

    if high_value:
        findings.append(Finding(
            module="passrole",
            severity="CRITICAL",
            title=f"PassRole Targets: {len(high_value)} high-privilege roles discovered",
            description=(
                f"The following roles have admin-level policies attached and could be "
                f"used as PassRole escalation targets."
            ),
            evidence={"high_value_roles": high_value, "total_roles_scanned": len(role_names)},
            cloudtrail_events=["ListRoles", "ListAttachedRolePolicies"],
        ))
    else:
        findings.append(Finding(
            "passrole", "INFO",
            f"PassRole: No admin-level roles found in first {len(role_names)} roles",
            "No obvious PassRole escalation targets identified.",
            evidence={"total_roles_scanned": len(role_names)},
        ))

    return findings

# ─────────────────────────────────────────────────────────────────────────────
# Module: UpdateAssumeRolePolicy
# ─────────────────────────────────────────────────────────────────────────────

def module_update_trust_policy(
    creds: dict,
    identity: Identity,
    region: str = "us-east-1",
) -> list[Finding]:
    """
    Check if caller can UpdateAssumeRolePolicy on any high-privilege role.
    Uses SimulatePrincipalPolicy scoped to each role ARN.
    """
    findings: list[Finding] = []

    body = "Action=ListRoles&MaxItems=50&Version=2010-05-08"
    try:
        resp = sigv4_post("https://iam.amazonaws.com/", body, creds, "iam", region)
    except requests.RequestException as e:
        return [Finding("trust_policy", "HIGH", "ListRoles failed", str(e))]

    if _is_denied(resp.text):
        return [Finding("trust_policy", "INFO", "iam:ListRoles denied", "Cannot enumerate roles.")]

    role_arns = _extract_all(r"(arn:aws:iam::[0-9]{12}:role/[^<\s]+)", resp.text)

    exploitable: list[str] = []
    for role_arn in role_arns[:20]:
        sim_body = (
            f"Action=SimulatePrincipalPolicy"
            f"&PolicySourceArn={urllib.parse.quote(identity.arn)}"
            f"&ActionNames.member.1=iam%3AUpdateAssumeRolePolicy"
            f"&ActionNames.member.2=sts%3AAssumeRole"
            f"&ResourceArns.member.1={urllib.parse.quote(role_arn)}"
            f"&Version=2010-05-08"
        )
        try:
            sim_resp = sigv4_post("https://iam.amazonaws.com/", sim_body, creds, "iam", region)
            time.sleep(0.05)
        except requests.RequestException:
            continue

        decisions = _extract_all(r"<EvalDecision>([^<]+)</EvalDecision>", sim_resp.text)
        if decisions.count("allowed") >= 2:
            exploitable.append(role_arn)

    if exploitable:
        findings.append(Finding(
            module="trust_policy",
            severity="CRITICAL",
            title=f"UpdateAssumeRolePolicy exploitable on {len(exploitable)} role(s)",
            description=(
                f"Caller can rewrite trust policies AND assume the role on: "
                + ", ".join(exploitable)
            ),
            evidence={"exploitable_role_arns": exploitable},
            cloudtrail_events=["UpdateAssumeRolePolicy", "AssumeRole"],
        ))
    else:
        findings.append(Finding(
            "trust_policy", "INFO",
            "UpdateAssumeRolePolicy: No exploitable roles",
            "No roles found where both UpdateAssumeRolePolicy and AssumeRole are allowed.",
        ))

    return findings

# ─────────────────────────────────────────────────────────────────────────────
# Output
# ─────────────────────────────────────────────────────────────────────────────

def print_identity_panel(identity: Identity) -> None:
    grid = Table.grid(expand=True)
    grid.add_column()
    grid.add_column()
    grid.add_row("[bold]ARN[/bold]", f"  {identity.arn}")
    grid.add_row("[bold]Account[/bold]", f"  {identity.account_id}")
    grid.add_row("[bold]UserID[/bold]", f"  {identity.user_id}")
    grid.add_row("[bold]Type[/bold]", f"  {identity.principal_type}")
    if identity.session_name:
        grid.add_row("[bold]Session[/bold]", f"  {identity.session_name}")
    console.print(Panel(grid, title="[bold cyan]Caller Identity[/bold cyan]", border_style="cyan"))

def print_findings(findings: list[Finding]) -> None:
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    sorted_findings = sorted(findings, key=lambda f: sev_order.get(f.severity, 9))

    for f in sorted_findings:
        color = SEVERITY_COLOR.get(f.severity, "white")
        title_text = Text()
        title_text.append(f"[{f.severity}] ", style=color)
        title_text.append(f.title)

        evidence_lines = ""
        if f.evidence:
            evidence_lines = "\n[dim]Evidence:[/dim]\n"
            for k, v in f.evidence.items():
                if isinstance(v, list):
                    evidence_lines += f"  [dim]{k}:[/dim] {', '.join(str(x) for x in v[:5])}"
                    if len(v) > 5:
                        evidence_lines += f" (+{len(v)-5} more)"
                    evidence_lines += "\n"
                elif isinstance(v, dict):
                    evidence_lines += f"  [dim]{k}:[/dim] {json.dumps(v)[:120]}\n"
                else:
                    evidence_lines += f"  [dim]{k}:[/dim] {v}\n"

        ct_lines = ""
        if f.cloudtrail_events and f.severity not in ("INFO",):
            ct_lines = f"\n[dim]CloudTrail events to alert:[/dim] [yellow]{', '.join(f.cloudtrail_events)}[/yellow]"

        body = f.description + evidence_lines + ct_lines

        console.print(Panel(
            body,
            title=title_text,
            border_style=color.replace("bold ", ""),
        ))

def print_paths_table(confirmed_paths: list[str], all_paths: dict) -> None:
    table = Table(title="Escalation Path Summary", box=box.ROUNDED,
                  border_style="cyan", show_lines=True)
    table.add_column("Path", style="bold")
    table.add_column("Status")
    table.add_column("Required Actions", style="dim")

    for path_name, required in all_paths.items():
        if path_name in confirmed_paths:
            status = Text("✓ CONFIRMED", style="bold red")
        else:
            status = Text("✗ not available", style="dim")
        table.add_row(path_name, status, ", ".join(required))

    console.print(table)

def print_allowed_actions(allowed: list[str]) -> None:
    if not allowed:
        console.print("[dim]No high-impact actions allowed (or SimulatePrincipalPolicy denied).[/dim]")
        return
    table = Table(title="Allowed High-Impact Actions", box=box.SIMPLE,
                  border_style="yellow")
    table.add_column("Action", style="bold yellow")
    for a in sorted(allowed):
        table.add_row(a)
    console.print(table)

# ─────────────────────────────────────────────────────────────────────────────
# Main orchestrator
# ─────────────────────────────────────────────────────────────────────────────

def run_scan(args: argparse.Namespace) -> ScanResult:
    result = ScanResult()
    start = time.monotonic()

    creds = load_credentials(args)
    region = args.region

    modules = {m.strip().lower() for m in args.modules.split(",")}
    run_all = "all" in modules

    all_findings: list[Finding] = []

    # ── Identity (always first) ──────────────────────────────────────────────
    identity, id_findings = module_identity(creds, region)
    result.identity = identity
    all_findings.extend(id_findings)

    if not identity.arn:
        result.findings = all_findings
        return result

    print_identity_panel(identity)

    # ── SimulatePrincipalPolicy ───────────────────────────────────────────────
    if run_all or "simulate" in modules or "enum" in modules:
        console.print("\n[bold cyan]→ Running SimulatePrincipalPolicy sweep...[/bold cyan]")
        allowed, sim_findings = module_simulate(creds, identity, region)
        result.allowed_actions = allowed
        all_findings.extend(sim_findings)

        if allowed:
            print_allowed_actions(allowed)

        # Path matching
        confirmed, path_findings = module_path_analysis(allowed, identity)
        result.confirmed_paths = confirmed
        all_findings.extend(path_findings)
        print_paths_table(confirmed, ESCALATION_PATHS)

    # ── Concurrent additional modules ─────────────────────────────────────────
    module_funcs = {}

    if run_all or "createpolicy" in modules:
        module_funcs["createpolicy"] = lambda: module_createpolicy(
            creds, identity, dry_run=args.dry_run, region=region
        )

    if run_all or "passrole" in modules:
        module_funcs["passrole"] = lambda: module_passrole(creds, identity, region)

    if run_all or "trust" in modules or "updateassumerolepolicy" in modules:
        module_funcs["trust_policy"] = lambda: module_update_trust_policy(
            creds, identity, region
        )

    if run_all or "imds" in modules:
        module_funcs["imds"] = lambda: module_imds()

    if module_funcs:
        console.print(
            f"\n[bold cyan]→ Running {len(module_funcs)} additional modules "
            f"({'dry-run' if args.dry_run else 'LIVE'})...[/bold cyan]"
        )
        with ThreadPoolExecutor(max_workers=4) as pool:
            futures = {pool.submit(fn): name for name, fn in module_funcs.items()}
            for future in as_completed(futures):
                mod_name = futures[future]
                try:
                    mod_findings = future.result()
                    all_findings.extend(mod_findings)
                    console.print(f"  [dim]✓ {mod_name} — {len(mod_findings)} finding(s)[/dim]")
                except Exception as e:
                    result.errors.append(f"{mod_name}: {e}")
                    console.print(f"  [red]✗ {mod_name} error: {e}[/red]")

    result.findings = all_findings
    result.scan_duration_s = round(time.monotonic() - start, 2)
    return result

# ─────────────────────────────────────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────────────────────────────────────

def main() -> int:
    parser = argparse.ArgumentParser(
        description="AWS IAM Privilege Escalation Scanner — Callmezaddy",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    cred_group = parser.add_argument_group("Credentials")
    cred_group.add_argument("--access-key",    metavar="KEY",    help="AWS Access Key ID")
    cred_group.add_argument("--secret-key",    metavar="SECRET", help="AWS Secret Access Key")
    cred_group.add_argument("--session-token", metavar="TOKEN",  help="AWS Session Token")
    cred_group.add_argument("--profile",       metavar="NAME",   help="AWS profile name")
    cred_group.add_argument("--region",        default="us-east-1", metavar="REGION",
                            help="AWS region (default: us-east-1)")

    scan_group = parser.add_argument_group("Scan control")
    scan_group.add_argument(
        "--modules", default="all",
        metavar="MODULES",
        help=(
            "Comma-separated modules to run. Options: "
            "all, enum, simulate, createpolicy, passrole, trust, imds. "
            "Default: all"
        ),
    )
    scan_group.add_argument(
        "--dry-run", action="store_true",
        help="Skip write-side-effect probes (CreatePolicy etc.)",
    )

    out_group = parser.add_argument_group("Output")
    out_group.add_argument("--json",   action="store_true", help="Output JSON findings")
    out_group.add_argument("--output", metavar="FILE",      help="Write JSON output to file")
    out_group.add_argument("--quiet",  action="store_true", help="Suppress banner and progress")

    args = parser.parse_args()

    if not args.quiet:
        console.print(BANNER, style="bold cyan")

    result = run_scan(args)

    # ── Print findings ────────────────────────────────────────────────────────
    if not args.quiet:
        console.print("\n[bold]─── Findings ────────────────────────────────────────[/bold]")
        print_findings(result.findings)

    # ── Summary ──────────────────────────────────────────────────────────────
    critical = sum(1 for f in result.findings if f.severity == "CRITICAL")
    high     = sum(1 for f in result.findings if f.severity == "HIGH")

    console.print(
        f"\n[bold]Scan complete[/bold] in {result.scan_duration_s}s — "
        f"[red]{critical} CRITICAL[/red] / [yellow]{high} HIGH[/yellow] / "
        f"{len(result.confirmed_paths)} escalation paths confirmed"
    )

    if result.errors:
        console.print(f"[yellow]{len(result.errors)} module error(s): {result.errors}[/yellow]")

    # ── JSON output ──────────────────────────────────────────────────────────
    if args.json or args.output:
        output_data = {
            "scan_metadata": {
                "version": VERSION,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "duration_s": result.scan_duration_s,
                "region": args.region,
                "dry_run": args.dry_run,
            },
            "identity": asdict(result.identity) if result.identity else {},
            "allowed_actions": result.allowed_actions,
            "confirmed_escalation_paths": result.confirmed_paths,
            "findings": [asdict(f) for f in result.findings],
            "errors": result.errors,
        }
        json_str = json.dumps(output_data, indent=2)

        if args.output:
            with open(args.output, "w") as fh:
                fh.write(json_str)
            console.print(f"[dim]JSON findings written to {args.output}[/dim]")
        else:
            print(json_str)

    # Exit code for pipeline integration
    if critical > 0:
        return 1
    if high > 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
