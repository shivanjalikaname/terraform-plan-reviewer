"""Create or update one sticky review comment on the pull request."""

from __future__ import annotations

import json
import os
import urllib.request

from .report import MARKER


class GitHubError(Exception):
    pass


def _request(method: str, url: str, token: str, body: dict | None = None) -> object:
    if not url.startswith("https://"):
        raise GitHubError("GitHub API URL must use https")
    req = urllib.request.Request(  # noqa: S310 (https enforced above)
        url,
        data=json.dumps(body).encode() if body is not None else None,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:  # noqa: S310
            return json.loads(resp.read() or b"null")
    except urllib.error.HTTPError as exc:
        raise GitHubError(f"{method} {url.split('?')[0]} -> HTTP {exc.code}") from exc


def pr_number_from_event(event_path: str) -> int:
    with open(event_path, encoding="utf-8") as fh:
        event = json.load(fh)
    number = (event.get("pull_request") or {}).get("number")
    if not number:
        raise GitHubError("not a pull_request event; nothing to comment on")
    return int(number)


def upsert_comment(
    body: str,
    token: str | None = None,
    repo: str | None = None,
    pr: int | None = None,
    api: str | None = None,
) -> str:
    token = token or os.environ.get("GITHUB_TOKEN", "")
    repo = repo or os.environ.get("GITHUB_REPOSITORY", "")
    api = (api or os.environ.get("GITHUB_API_URL", "https://api.github.com")).rstrip("/")
    if not token or not repo:
        raise GitHubError("GITHUB_TOKEN and GITHUB_REPOSITORY are required to comment")
    if pr is None:
        pr = pr_number_from_event(os.environ.get("GITHUB_EVENT_PATH", ""))

    base = f"{api}/repos/{repo}/issues"
    page = 1
    while True:
        comments = _request("GET", f"{base}/{pr}/comments?per_page=100&page={page}", token)
        for c in comments or []:
            if MARKER in (c.get("body") or ""):
                _request("PATCH", f"{base}/comments/{c['id']}", token, {"body": body})
                return "updated"
        if not comments or len(comments) < 100:
            break
        page += 1
    _request("POST", f"{base}/{pr}/comments", token, {"body": body})
    return "created"
