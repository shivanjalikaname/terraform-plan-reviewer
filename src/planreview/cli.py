"""tf-plan-review command line.

Exit codes:
  0  reviewed, risk below --fail-on (or no gate)
  1  risk is at or above --fail-on
  2  bad input or usage
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__
from .github import GitHubError, upsert_comment
from .plan import load_plan
from .report import Outcome, to_json, to_markdown
from .reviewer import ClaudeReviewer, ReviewUnavailable
from .rules import SEVERITIES, evaluate, severity_rank


def _has_credentials() -> bool:
    keys = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_FEDERATION_RULE_ID")
    return any(os.environ.get(k) for k in keys)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="tf-plan-review",
        description="Review a terraform plan: rule checks plus an optional Claude summary.",
    )
    p.add_argument("plan", type=Path, help="output of: terraform show -json tfplan > plan.json")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("--no-ai", action="store_true", help="rules only; send nothing to the API")
    p.add_argument("--model", default=os.environ.get("PLAN_REVIEW_MODEL", "claude-opus-5-5"))
    p.add_argument("--effort", default="high", choices=["low", "medium", "high", "xhigh", "max"])
    p.add_argument("-f", "--format", choices=["markdown", "json"], default="markdown")
    p.add_argument("-o", "--output", type=Path, help="write the report here instead of stdout")
    p.add_argument("--title", default="Terraform plan review", help="comment heading")
    p.add_argument(
        "--comment",
        action="store_true",
        help="create/update the PR comment (needs GITHUB_TOKEN in Actions)",
    )
    p.add_argument("--fail-on", choices=SEVERITIES, help="exit 1 at or above this risk")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):  # Windows consoles default to a legacy code page
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    try:
        plan = load_plan(args.plan)
    except (OSError, ValueError) as exc:
        print(f"tf-plan-review: {exc}", file=sys.stderr)
        return 2

    findings = evaluate(plan)
    outcome = Outcome(plan, findings, None)

    if not plan.changes:
        outcome.ai_note = "no changes"
    elif args.no_ai:
        outcome.ai_note = "disabled with --no-ai"
    elif not _has_credentials():
        outcome.ai_note = "no ANTHROPIC_API_KEY set"
    else:
        try:
            outcome.review = ClaudeReviewer(model=args.model, effort=args.effort).review(
                plan, findings
            )
        except ReviewUnavailable as exc:
            outcome.ai_note = str(exc)
            print(f"tf-plan-review: AI review skipped: {exc}", file=sys.stderr)

    md = to_markdown(outcome, args.title)
    report = md if args.format == "markdown" else to_json(outcome)
    if args.output:
        args.output.write_text(report + "\n", encoding="utf-8")
    else:
        print(report)

    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(md + "\n")

    if args.comment:
        try:
            print(f"tf-plan-review: PR comment {upsert_comment(md)}", file=sys.stderr)
        except (GitHubError, OSError) as exc:
            print(f"tf-plan-review: could not comment: {exc}", file=sys.stderr)

    if args.fail_on and severity_rank(outcome.risk) >= severity_rank(args.fail_on):
        print(
            f"tf-plan-review: risk {outcome.risk} is at or above --fail-on {args.fail_on}",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
