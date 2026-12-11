"""Render the PR comment (Markdown) or a JSON result."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass

from .plan import Plan
from .reviewer import ReviewResult
from .rules import Finding, max_severity, severity_rank

MARKER = "<!-- terraform-plan-reviewer -->"
BADGE = {"low": "🟢 LOW", "medium": "🟡 MEDIUM", "high": "🟠 HIGH", "critical": "🔴 CRITICAL"}


@dataclass
class Outcome:
    plan: Plan
    findings: list[Finding]
    review: ReviewResult | None
    ai_note: str = ""

    @property
    def risk(self) -> str:
        levels = [f.severity for f in self.findings]
        if self.review:
            levels.append(self.review.review.risk)
        return max_severity(levels)


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def to_markdown(o: Outcome, title: str = "Terraform plan review") -> str:
    c = o.plan.counts()
    lines = [
        MARKER,
        f"## {title}: {BADGE[o.risk]}",
        "",
        f"**{c['create']}** to create · **{c['update']}** to update · "
        f"**{c['replace']}** to replace · **{c['delete']}** to destroy",
        "",
    ]
    if o.review:
        lines += [o.review.review.summary, ""]
    elif o.ai_note:
        lines += [f"_AI summary unavailable ({o.ai_note}); rule checks below still ran._", ""]

    if o.findings:
        lines += ["### Rule findings", "", "| Severity | Resource | Finding |", "|---|---|---|"]
        for f in o.findings:
            lines.append(f"| {BADGE[f.severity]} | `{f.address}` | {_cell(f.message)} |")
        lines.append("")
    else:
        lines += ["No rule findings.", ""]

    if o.review and o.review.review.concerns:
        lines += ["### Reviewer notes", ""]
        concerns = sorted(o.review.review.concerns, key=lambda x: -severity_rank(x.severity))
        for k in concerns:
            lines.append(
                f"- **{BADGE[k.severity]} `{k.address}`**: {k.explanation} "
                f"_Recommendation:_ {k.recommendation}"
            )
        lines.append("")
    if o.review and o.review.review.checks_before_apply:
        lines += ["### Before you apply", ""]
        lines += [f"- [ ] {item}" for item in o.review.review.checks_before_apply]
        lines.append("")

    destroyed = [ch.address for ch in o.plan.changes if ch.is_destructive]
    if destroyed:
        lines += ["<details><summary>Destroyed or replaced resources</summary>", ""]
        lines += [f"- `{a}`" for a in destroyed]
        lines += ["", "</details>", ""]

    footer = "Rules decide the minimum risk; the AI summary can raise it, never lower it."
    if o.review:
        footer += f" Tokens: {o.review.input_tokens} in / {o.review.output_tokens} out."
    lines.append(f"<sub>{footer} Secret values are masked before anything is sent.</sub>")
    return "\n".join(lines)


def to_json(o: Outcome) -> str:
    return json.dumps(
        {
            "risk": o.risk,
            "counts": o.plan.counts(),
            "findings": [asdict(f) for f in o.findings],
            "review": o.review.review.model_dump() if o.review else None,
            "ai_note": o.ai_note or None,
        },
        indent=2,
    )
