import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import anthropic
import pytest

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"

REVIEW = {
    "summary": "Replaces the orders database and opens SSH to the internet.",
    "risk": "high",
    "concerns": [
        {
            "address": "aws_db_instance.orders",
            "severity": "critical",
            "explanation": "The engine upgrade forces replacement and no final snapshot is taken.",
            "recommendation": "Take a manual snapshot and upgrade in place instead.",
        }
    ],
    "checks_before_apply": ["Confirm a recent snapshot of orders exists"],
}


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for key in (
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "ANTHROPIC_FEDERATION_RULE_ID",
        "GITHUB_TOKEN",
        "GITHUB_STEP_SUMMARY",
        "GITHUB_REPOSITORY",
    ):
        monkeypatch.delenv(key, raising=False)


def message(text=None, stop_reason="end_turn"):
    return {
        "id": "msg_test",
        "type": "message",
        "role": "assistant",
        "model": "claude-opus-5-5",
        "content": [{"type": "text", "text": text}] if text is not None else [],
        "stop_reason": stop_reason,
        "stop_sequence": None,
        "usage": {"input_tokens": 2100, "output_tokens": 450},
    }


@pytest.fixture
def stub():
    """A local HTTP server standing in for the API: checks the request we send and how we
    handle each response, with the real SDK and no API key. It says nothing about the
    quality of the model's answers."""
    state = {"status": 200, "body": message(json.dumps(REVIEW)), "requests": []}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            state["requests"].append({"path": self.path, "headers": self.headers, "body": body})
            payload = json.dumps(state["body"]).encode()
            self.send_response(state["status"])
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    state["url"] = f"http://127.0.0.1:{server.server_port}"
    state["client"] = anthropic.Anthropic(api_key="test-key", base_url=state["url"], max_retries=0)
    yield state
    server.shutdown()
