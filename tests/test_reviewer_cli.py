import json

import pytest
from conftest import EXAMPLES, REVIEW, message

from planreview import cli, github
from planreview.plan import load_plan
from planreview.report import MARKER, Outcome, to_markdown
from planreview.reviewer import ClaudeReviewer, ReviewResult, ReviewUnavailable, render_plan
from planreview.rules import evaluate


@pytest.fixture
def risky():
    plan = load_plan(EXAMPLES / "risky-plan.json")
    return plan, evaluate(plan)


# ---- the Claude call, against a local stub of the API


def test_returns_validated_review_and_usage(stub, risky):
    result = ClaudeReviewer(client=stub["client"]).review(*risky)
    assert result.review.risk == "high"
    assert result.review.concerns[0].address == "aws_db_instance.orders"
    assert (result.input_tokens, result.output_tokens) == (2100, 450)


def test_request_shape_and_no_secrets_sent(stub, risky):
    ClaudeReviewer(client=stub["client"]).review(*risky)
    (req,) = stub["requests"]
    body = req["body"]
    assert req["path"].startswith("/v1/messages")
    assert body["model"] == "claude-opus-5-5"
    assert body["fallbacks"] == "default"
    assert "server-side-fallback-2026-07-01" in req["headers"]["anthropic-beta"]
    assert body["output_config"]["effort"] == "high"
    assert body["output_config"]["format"]["type"] == "json_schema"
    sent = json.dumps(body)
    assert "example-not-real" not in sent
    assert "(redacted)" in sent and "aws_db_instance.orders" in sent


@pytest.mark.parametrize("stop_reason", ["refusal", "max_tokens"])
def test_early_stop_is_unavailable(stub, risky, stop_reason):
    stub["body"] = message(stop_reason=stop_reason)
    with pytest.raises(ReviewUnavailable, match=stop_reason):
        ClaudeReviewer(client=stub["client"]).review(*risky)


@pytest.mark.parametrize(
    ("status", "match"), [(401, "API key"), (429, "rate limited"), (500, "API error 500")]
)
def test_api_errors_are_unavailable(stub, risky, status, match):
    stub["status"] = status
    stub["body"] = {"type": "error", "error": {"type": "api_error", "message": "x"}}
    with pytest.raises(ReviewUnavailable, match=match):
        ClaudeReviewer(client=stub["client"]).review(*risky)


def test_plan_text_is_escaped(risky):
    plan, findings = risky
    text = render_plan(plan, findings)
    assert text.startswith("<plan>") and text.endswith("</plan>")
    assert "<change address=" in text and "</rule_findings>" in text


# ---- risk floor and report


def _result(risk):
    from planreview.reviewer import Review

    return ReviewResult(Review.model_validate({**REVIEW, "risk": risk}), 10, 5)


def test_model_cannot_lower_rule_risk(risky):
    plan, findings = risky
    assert Outcome(plan, findings, _result("low")).risk == "critical"


def test_model_can_raise_risk():
    plan = load_plan(EXAMPLES / "safe-plan.json")
    assert Outcome(plan, [], _result("high")).risk == "high"


def test_markdown_has_marker_and_escapes(risky):
    md = to_markdown(Outcome(*risky, _result("high")))
    assert md.startswith(MARKER)
    assert "CRITICAL" in md and "Before you apply" in md and "Tokens: 10 in / 5 out" in md


# ---- CLI


def test_cli_without_key_runs_rules_only(capsys):
    assert cli.main([str(EXAMPLES / "risky-plan.json")]) == 0
    out = capsys.readouterr().out
    assert "no ANTHROPIC_API_KEY set" in out and "CRITICAL" in out


def test_cli_fail_on_gate():
    assert cli.main([str(EXAMPLES / "risky-plan.json"), "--no-ai", "--fail-on", "high"]) == 1
    assert cli.main([str(EXAMPLES / "safe-plan.json"), "--no-ai", "--fail-on", "medium"]) == 0


def test_cli_bad_input_is_usage_error(tmp_path):
    bad = tmp_path / "plan.json"
    bad.write_text("not json")
    assert cli.main([str(bad)]) == 2
    assert cli.main([str(tmp_path / "missing.json")]) == 2


def test_cli_api_failure_falls_back(monkeypatch, capsys):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")

    def boom(self, plan, findings):
        raise ReviewUnavailable("could not reach the API")

    monkeypatch.setattr(cli.ClaudeReviewer, "review", boom)
    assert cli.main([str(EXAMPLES / "risky-plan.json"), "-f", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["risk"] == "critical" and data["ai_note"] == "could not reach the API"


def test_cli_writes_step_summary(tmp_path, monkeypatch):
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    cli.main([str(EXAMPLES / "safe-plan.json"), "--no-ai"])
    assert MARKER in summary.read_text(encoding="utf-8")


# ---- sticky PR comment


def test_upsert_updates_existing_comment(monkeypatch):
    calls = []

    def fake(method, url, token, body=None):
        calls.append((method, url))
        if method == "GET":
            return [{"id": 1, "body": "unrelated"}, {"id": 7, "body": f"{MARKER}\nold"}]
        return {}

    monkeypatch.setattr(github, "_request", fake)
    assert github.upsert_comment("new", token="t", repo="o/r", pr=5) == "updated"
    assert calls[-1] == ("PATCH", "https://api.github.com/repos/o/r/issues/comments/7")


def test_upsert_creates_when_missing(monkeypatch):
    calls = []
    monkeypatch.setattr(
        github,
        "_request",
        lambda m, u, t, b=None: calls.append((m, u)) or ([] if m == "GET" else {}),
    )
    assert github.upsert_comment("new", token="t", repo="o/r", pr=5) == "created"
    assert calls[-1] == ("POST", "https://api.github.com/repos/o/r/issues/5/comments")


def test_upsert_needs_token():
    with pytest.raises(github.GitHubError):
        github.upsert_comment("x", token="", repo="o/r", pr=1)
