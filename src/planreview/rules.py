"""Deterministic risk rules. These decide the minimum risk level; the model can raise it,
never lower it, so a missed explanation can't turn a dangerous plan into a green one."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from .plan import Change, Plan

SEVERITIES = ("low", "medium", "high", "critical")

# Destroying these loses data, not just infrastructure.
STATEFUL_TYPES = {
    "aws_db_instance",
    "aws_rds_cluster",
    "aws_dynamodb_table",
    "aws_s3_bucket",
    "aws_ebs_volume",
    "aws_efs_file_system",
    "aws_elasticache_cluster",
    "aws_elasticache_replication_group",
    "aws_kms_key",
    "aws_opensearch_domain",
    "aws_docdb_cluster",
    "aws_redshift_cluster",
    "aws_secretsmanager_secret",
    "azurerm_mssql_database",
    "azurerm_postgresql_flexible_server",
    "azurerm_storage_account",
    "google_sql_database_instance",
    "google_storage_bucket",
}
OPEN_CIDRS = {"0.0.0.0/0", "::/0"}
WEB_PORTS = {80, 443}


@dataclass(frozen=True)
class Finding:
    severity: str
    rule: str
    address: str
    message: str


def severity_rank(severity: str) -> int:
    return SEVERITIES.index(severity)


def max_severity(levels: list[str]) -> str:
    return max(levels, key=severity_rank, default="low")


# --------------------------------------------------------------------------- helpers


def _ports(rule: dict[str, Any]) -> tuple[int, int]:
    return int(rule.get("from_port") or 0), int(rule.get("to_port") or 65535)


def _open_to_world(rule: dict[str, Any]) -> bool:
    cidrs = set(rule.get("cidr_blocks") or []) | set(rule.get("ipv6_cidr_blocks") or [])
    cidrs |= {rule.get("cidr_ipv4"), rule.get("cidr_ipv6")} - {None}
    return bool(cidrs & OPEN_CIDRS)


def _non_web_ports(rule: dict[str, Any]) -> str | None:
    if str(rule.get("protocol", "tcp")) in {"-1", "all"}:
        return "all ports"
    lo, hi = _ports(rule)
    if lo == hi and lo in WEB_PORTS:
        return None
    return f"port {lo}" if lo == hi else f"ports {lo}-{hi}"


def _policy_statements(doc: Any) -> list[dict]:
    if isinstance(doc, str):
        try:
            doc = json.loads(doc)
        except json.JSONDecodeError:
            return []
    if not isinstance(doc, dict):
        return []
    stmts = doc.get("Statement", [])
    return stmts if isinstance(stmts, list) else [stmts]


def _as_list(value: Any) -> list:
    return value if isinstance(value, list) else [value]


# --------------------------------------------------------------------------- rules


def destructive_changes(c: Change) -> list[Finding]:
    if not c.is_destructive:
        return []
    verb = "replaced (destroyed, then recreated)" if c.action == "replace" else "destroyed"
    if c.type in STATEFUL_TYPES:
        return [
            Finding(
                "critical",
                "stateful-destroy",
                c.address,
                f"Stateful resource will be {verb}; its data is lost unless backed up.",
            )
        ]
    return [Finding("medium", "destroy", c.address, f"Resource will be {verb}.")]


def open_security_groups(c: Change) -> list[Finding]:
    if c.action not in {"create", "update", "replace"}:
        return []
    rules: list[dict] = []
    if c.type == "aws_security_group":
        rules = list(c.after.get("ingress") or [])
    elif c.type == "aws_security_group_rule" and c.after.get("type") == "ingress":
        rules = [c.after]
    elif c.type == "aws_vpc_security_group_ingress_rule":
        rules = [{**c.after, "protocol": c.after.get("ip_protocol", "tcp")}]
    out = []
    for r in rules:
        if not isinstance(r, dict) or not _open_to_world(r):
            continue
        ports = _non_web_ports(r)
        if ports:
            out.append(
                Finding(
                    "high",
                    "open-ingress",
                    c.address,
                    f"Ingress on {ports} is open to the whole internet.",
                )
            )
    return out


def wildcard_iam(c: Change) -> list[Finding]:
    if c.action not in {"create", "update", "replace"}:
        return []
    out = []
    for key in ("policy", "inline_policy", "assume_role_policy"):
        docs = c.after.get(key)
        for doc in _as_list(docs):
            if isinstance(doc, dict) and "policy" in doc:  # inline_policy blocks
                doc = doc["policy"]
            for st in _policy_statements(doc):
                if st.get("Effect", "Allow") != "Allow":
                    continue
                actions = {str(a) for a in _as_list(st.get("Action", []))}
                resources = {str(r) for r in _as_list(st.get("Resource", []))}
                principal = st.get("Principal")
                if "*" in actions and "*" in resources:
                    out.append(
                        Finding(
                            "critical",
                            "iam-admin",
                            c.address,
                            "Policy allows every action on every resource (*:*).",
                        )
                    )
                elif any(a.endswith(":*") for a in actions) and "*" in resources:
                    out.append(
                        Finding(
                            "high",
                            "iam-wildcard",
                            c.address,
                            "Policy grants a whole service (service:*) on all resources.",
                        )
                    )
                if key == "assume_role_policy" and principal in ("*", {"AWS": "*"}):
                    out.append(
                        Finding(
                            "critical",
                            "iam-public-trust",
                            c.address,
                            "Role can be assumed by any AWS principal.",
                        )
                    )
    return out


def public_storage(c: Change) -> list[Finding]:
    if c.action == "delete":
        return []
    a = c.after
    if c.type == "aws_s3_bucket_public_access_block":
        off = [
            k
            for k in (
                "block_public_acls",
                "block_public_policy",
                "ignore_public_acls",
                "restrict_public_buckets",
            )
            if a.get(k) is False
        ]
        if off:
            return [
                Finding(
                    "high",
                    "s3-public",
                    c.address,
                    f"S3 public access protection turned off: {', '.join(off)}.",
                )
            ]
    if c.type == "aws_s3_bucket_acl" and a.get("acl") in {"public-read", "public-read-write"}:
        return [Finding("high", "s3-public", c.address, f"Bucket ACL is {a['acl']}.")]
    return []


def database_settings(c: Change) -> list[Finding]:
    if c.type not in {"aws_db_instance", "aws_rds_cluster"}:
        return []
    a, out = c.after, []
    if c.action != "delete":
        if a.get("publicly_accessible") is True:
            out.append(
                Finding(
                    "high",
                    "db-public",
                    c.address,
                    "Database is reachable from the internet (publicly_accessible).",
                )
            )
        if a.get("storage_encrypted") is False:
            out.append(
                Finding("medium", "db-unencrypted", c.address, "Database storage is not encrypted.")
            )
        if a.get("deletion_protection") is False and "deletion_protection" in c.changed_keys:
            out.append(
                Finding(
                    "medium",
                    "db-deletion-protection",
                    c.address,
                    "Deletion protection is being turned off.",
                )
            )
    if c.is_destructive and c.before.get("skip_final_snapshot") is True:
        out.append(
            Finding(
                "critical",
                "db-no-final-snapshot",
                c.address,
                "Database is destroyed with skip_final_snapshot = true: no backup.",
            )
        )
    return out


RULES = (destructive_changes, open_security_groups, wildcard_iam, public_storage, database_settings)


def evaluate(plan: Plan) -> list[Finding]:
    findings = [f for c in plan.changes for rule in RULES for f in rule(c)]
    findings.sort(key=lambda f: (-severity_rank(f.severity), f.address))
    return findings
