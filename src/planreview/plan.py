"""Read `terraform show -json <planfile>` output into a small, redacted model."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

REDACTED = "(redacted)"
UNKNOWN = "(known after apply)"

# Attribute names that hold secrets even when the provider forgot to mark them sensitive.
_SECRET_NAME = re.compile(
    r"(password|passwd|secret|token|private_key|access_key|api_key|credentials?|"
    r"connection_string|user_data)$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Change:
    address: str
    type: str
    action: str  # create | update | delete | replace | read | no-op
    before: dict[str, Any] = field(default_factory=dict)
    after: dict[str, Any] = field(default_factory=dict)
    changed_keys: tuple[str, ...] = ()

    @property
    def is_destructive(self) -> bool:
        return self.action in {"delete", "replace"}


@dataclass(frozen=True)
class Plan:
    terraform_version: str
    changes: list[Change]

    def counts(self) -> dict[str, int]:
        out = {"create": 0, "update": 0, "replace": 0, "delete": 0}
        for c in self.changes:
            if c.action in out:
                out[c.action] += 1
        return out


def _action(actions: list[str]) -> str:
    if actions in (["delete", "create"], ["create", "delete"]):
        return "replace"
    if len(actions) == 1:
        return actions[0]
    return "+".join(actions)


def redact(value: Any, sensitive: Any = False, unknown: Any = False, key: str = "") -> Any:
    """Mask values Terraform marks sensitive, values with secret-like names, and unknowns."""
    if sensitive is True or (key and _SECRET_NAME.search(key) and value not in (None, "", [])):
        return REDACTED
    if unknown is True:
        return UNKNOWN
    if isinstance(value, dict):
        s = sensitive if isinstance(sensitive, dict) else {}
        u = unknown if isinstance(unknown, dict) else {}
        out = {k: redact(v, s.get(k, False), u.get(k, False), k) for k, v in value.items()}
        for k, flag in u.items():  # attributes only known after apply are absent from `after`
            if flag is True and k not in out:
                out[k] = UNKNOWN
        return out
    if isinstance(value, list):
        s = sensitive if isinstance(sensitive, list) else []
        u = unknown if isinstance(unknown, list) else []
        return [
            redact(v, s[i] if i < len(s) else False, u[i] if i < len(u) else False, key)
            for i, v in enumerate(value)
        ]
    return value


def parse_plan(data: dict[str, Any]) -> Plan:
    if "resource_changes" not in data and "planned_values" not in data:
        raise ValueError("not a terraform plan JSON (run: terraform show -json tfplan)")
    changes = []
    for rc in data.get("resource_changes", []) or []:
        ch = rc.get("change", {})
        action = _action(ch.get("actions", ["no-op"]))
        if action in {"no-op", "read"}:
            continue
        before = redact(ch.get("before") or {}, ch.get("before_sensitive", False))
        after = redact(
            ch.get("after") or {}, ch.get("after_sensitive", False), ch.get("after_unknown", False)
        )
        keys = sorted(set(before) | set(after))
        changed = tuple(k for k in keys if before.get(k) != after.get(k))
        changes.append(Change(rc["address"], rc["type"], action, before, after, changed))
    return Plan(data.get("terraform_version", "unknown"), changes)


def load_plan(path: str | Path) -> Plan:
    with open(path, encoding="utf-8") as fh:
        try:
            data = json.load(fh)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}: not valid JSON ({exc.msg})") from exc
    return parse_plan(data)
