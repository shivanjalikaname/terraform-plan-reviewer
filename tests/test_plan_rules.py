import json

import pytest
from conftest import EXAMPLES

from planreview.plan import REDACTED, UNKNOWN, Change, load_plan, parse_plan, redact
from planreview.rules import evaluate, max_severity


def change(rtype, action, before=None, after=None, changed=()):
    return Change(f"{rtype}.x", rtype, action, before or {}, after or {}, tuple(changed))


def rules_for(*changes):
    from planreview.plan import Plan

    return {(f.rule, f.severity) for f in evaluate(Plan("1.9", list(changes)))}


# ---- plan parsing and redaction


def test_parse_skips_reads_and_classifies_replace():
    plan = load_plan(EXAMPLES / "risky-plan.json")
    actions = {c.address: c.action for c in plan.changes}
    assert actions["aws_db_instance.orders"] == "replace"
    assert plan.counts() == {"create": 1, "update": 2, "replace": 1, "delete": 1}
    assert all(
        not c.address.startswith("data.") for c in load_plan(EXAMPLES / "safe-plan.json").changes
    )


def test_sensitive_and_secret_named_values_are_masked():
    plan = load_plan(EXAMPLES / "risky-plan.json")
    db = next(c for c in plan.changes if c.type == "aws_db_instance")
    assert db.before["password"] == REDACTED and db.after["password"] == REDACTED
    assert db.after["endpoint"] == UNKNOWN
    assert "example-not-real" not in json.dumps([c.after for c in plan.changes])


@pytest.mark.parametrize("key", ["db_password", "client_secret", "auth_token", "user_data"])
def test_secret_like_names_masked_even_without_sensitive_flag(key):
    assert redact({key: "hunter2", "name": "web"}) == {key: REDACTED, "name": "web"}


def test_nested_sensitive_list():
    value = {"env": [{"name": "A", "value": "x"}]}
    flags = {"env": [{"value": True}]}
    assert redact(value, flags) == {"env": [{"name": "A", "value": REDACTED}]}


def test_rejects_non_plan_json():
    with pytest.raises(ValueError, match="terraform show -json"):
        parse_plan({"hello": "world"})


# ---- rules


def test_stateful_replace_is_critical_and_plain_delete_medium():
    assert ("stateful-destroy", "critical") in rules_for(change("aws_s3_bucket", "delete"))
    assert ("destroy", "medium") in rules_for(change("aws_instance", "delete"))
    assert rules_for(change("aws_s3_bucket", "create")) == set()


@pytest.mark.parametrize(
    ("ingress", "expected"),
    [
        ({"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}, True),
        ({"from_port": 0, "to_port": 0, "protocol": "-1", "ipv6_cidr_blocks": ["::/0"]}, True),
        (
            {"from_port": 443, "to_port": 443, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]},
            False,
        ),
        ({"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["10.0.0.0/8"]}, False),
    ],
)
def test_open_ingress(ingress, expected):
    found = rules_for(change("aws_security_group", "update", after={"ingress": [ingress]}))
    assert (("open-ingress", "high") in found) is expected


def test_vpc_ingress_rule_resource():
    c = change(
        "aws_vpc_security_group_ingress_rule",
        "create",
        after={"cidr_ipv4": "0.0.0.0/0", "from_port": 3306, "to_port": 3306, "ip_protocol": "tcp"},
    )
    assert ("open-ingress", "high") in rules_for(c)


def test_iam_wildcards():
    admin = json.dumps({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
    svc = json.dumps({"Statement": [{"Effect": "Allow", "Action": ["s3:*"], "Resource": "*"}]})
    deny = json.dumps({"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]})
    trust = json.dumps(
        {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]}
    )
    assert ("iam-admin", "critical") in rules_for(
        change("aws_iam_policy", "create", after={"policy": admin})
    )
    assert ("iam-wildcard", "high") in rules_for(
        change("aws_iam_policy", "create", after={"policy": svc})
    )
    assert rules_for(change("aws_iam_policy", "create", after={"policy": deny})) == set()
    assert ("iam-public-trust", "critical") in rules_for(
        change("aws_iam_role", "create", after={"assume_role_policy": trust})
    )


def test_database_settings():
    found = rules_for(
        change(
            "aws_db_instance",
            "update",
            before={"deletion_protection": True},
            after={
                "publicly_accessible": True,
                "storage_encrypted": False,
                "deletion_protection": False,
            },
            changed=["deletion_protection", "publicly_accessible"],
        )
    )
    assert {
        ("db-public", "high"),
        ("db-unencrypted", "medium"),
        ("db-deletion-protection", "medium"),
    } <= found


def test_example_plans_end_to_end():
    risky = evaluate(load_plan(EXAMPLES / "risky-plan.json"))
    assert max_severity([f.severity for f in risky]) == "critical"
    assert {f.rule for f in risky} >= {
        "stateful-destroy",
        "db-no-final-snapshot",
        "iam-admin",
        "open-ingress",
        "s3-public",
        "db-public",
        "destroy",
    }
    assert evaluate(load_plan(EXAMPLES / "safe-plan.json")) == []
