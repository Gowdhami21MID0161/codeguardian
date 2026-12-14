"""GitHub REST client for github-mcp.

Least privilege: read calls use the read token, write calls (check runs, reviews, comments) use a
separate write credential and never fall back to the read one. Phase 10 swaps the token providers
for GitHub App installation tokens (the Checks API only accepts GitHub App tokens).
"""

from __future__ import annotations

import re
from collections.abc import Callable

import httpx

from common.logging import mask_secrets

NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
REVIEW_EVENTS = {"APPROVE", "REQUEST_CHANGES", "COMMENT"}
CHECK_STATUS = {"queued", "in_progress", "completed"}
CHECK_CONCLUSIONS = {"success", "failure", "neutral", "cancelled", "timed_out", "action_required", "skipped"}
ANNOTATION_LEVELS = {"notice", "warning", "failure"}
MAX_BODY = 60_000
MAX_DIFF_BYTES = 1_000_000
MAX_FILES = 300

TokenProvider = Callable[[], str | None]


class GitHubError(RuntimeError):
    pass


class GitHubClient:
    def __init__(
        self,
        read_token: TokenProvider,
        write_token: TokenProvider,
        api_url: str = "https://api.github.com",
        transport: httpx.BaseTransport | None = None,
    ):
        self._read = read_token
        self._write = write_token
        self._http = httpx.Client(base_url=api_url, timeout=30, transport=transport)

    # ---------------------------------------------------------------- reads
    def get_pr(self, owner: str, repo: str, number: int) -> dict:
        pr = self._req("GET", f"{self._repo(owner, repo)}/pulls/{_num(number)}")
        return {
            "number": pr["number"],
            "title": pr["title"],
            "state": pr["state"],
            "head_sha": pr["head"]["sha"],
            "head_ref": pr["head"]["ref"],
            "base_ref": pr["base"]["ref"],
            "clone_url": pr["head"]["repo"]["clone_url"] if pr["head"].get("repo") else None,
            "author": pr["user"]["login"],
        }

    def get_pr_files(self, owner: str, repo: str, number: int) -> dict:
        files: list[dict] = []
        page = 1
        while len(files) < MAX_FILES:
            batch = self._req(
                "GET",
                f"{self._repo(owner, repo)}/pulls/{_num(number)}/files",
                params={"per_page": 100, "page": page},
            )
            files += [
                {
                    "filename": f["filename"],
                    "status": f["status"],
                    "additions": f["additions"],
                    "deletions": f["deletions"],
                    "previous_filename": f.get("previous_filename"),
                }
                for f in batch
            ]
            if len(batch) < 100:
                break
            page += 1
        return {"count": len(files), "truncated": len(files) >= MAX_FILES, "files": files[:MAX_FILES]}

    def get_pr_diff(self, owner: str, repo: str, number: int) -> dict:
        text = self._req(
            "GET",
            f"{self._repo(owner, repo)}/pulls/{_num(number)}",
            headers={"Accept": "application/vnd.github.diff"},
            raw=True,
        )
        truncated = len(text.encode()) > MAX_DIFF_BYTES
        return {"truncated": truncated, "diff": text[:MAX_DIFF_BYTES]}

    # ---------------------------------------------------------------- writes
    def create_check_run(
        self,
        owner: str,
        repo: str,
        head_sha: str,
        name: str = "CodeGuardian AI",
        details_url: str | None = None,
    ) -> dict:
        if not SHA_RE.match(head_sha):
            raise ValueError("head_sha must be a 40-character commit SHA")
        body = {"name": name[:100], "head_sha": head_sha, "status": "in_progress"}
        if details_url:
            body["details_url"] = details_url
        r = self._req("POST", f"{self._repo(owner, repo)}/check-runs", json=body, write=True)
        return {"check_run_id": r["id"], "status": r["status"], "html_url": r.get("html_url")}

    def update_check_run(
        self,
        owner: str,
        repo: str,
        check_run_id: int,
        status: str = "completed",
        conclusion: str | None = None,
        title: str = "CodeGuardian AI",
        summary: str = "",
        annotations: list[dict] | None = None,
    ) -> dict:
        if status not in CHECK_STATUS:
            raise ValueError(f"status must be one of {sorted(CHECK_STATUS)}")
        if status == "completed" and conclusion not in CHECK_CONCLUSIONS:
            raise ValueError(f"completed check runs need a conclusion in {sorted(CHECK_CONCLUSIONS)}")
        anns = [_annotation(a) for a in (annotations or [])]
        url = f"{self._repo(owner, repo)}/check-runs/{_num(check_run_id)}"
        # GitHub accepts at most 50 annotations per request: send the rest in follow-up updates.
        chunks = [anns[i : i + 50] for i in range(0, len(anns), 50)] or [[]]
        r: dict = {}
        for i, chunk in enumerate(chunks):
            output = {"title": title[:200], "summary": _body(summary), "annotations": chunk}
            body: dict = {"output": output}
            if i == len(chunks) - 1:  # completing the run must be the last call
                body["status"] = status
                if conclusion:
                    body["conclusion"] = conclusion
            r = self._req("PATCH", url, json=body, write=True)
        return {"check_run_id": r["id"], "status": r["status"], "conclusion": r.get("conclusion")}

    def submit_review(
        self, owner: str, repo: str, number: int, event: str, body: str, commit_id: str | None = None
    ) -> dict:
        if event not in REVIEW_EVENTS:
            raise ValueError(f"event must be one of {sorted(REVIEW_EVENTS)}")
        payload: dict = {"event": event, "body": _body(body)}
        if commit_id:
            if not SHA_RE.match(commit_id):
                raise ValueError("commit_id must be a 40-character commit SHA")
            payload["commit_id"] = commit_id
        r = self._req(
            "POST", f"{self._repo(owner, repo)}/pulls/{_num(number)}/reviews", json=payload, write=True
        )
        return {"review_id": r["id"], "state": r["state"]}

    def post_comment(self, owner: str, repo: str, number: int, body: str) -> dict:
        r = self._req(
            "POST",
            f"{self._repo(owner, repo)}/issues/{_num(number)}/comments",
            json={"body": _body(body)},
            write=True,
        )
        return {"comment_id": r["id"], "html_url": r.get("html_url")}

    # ---------------------------------------------------------------- helpers
    @staticmethod
    def _repo(owner: str, repo: str) -> str:
        if not (NAME_RE.match(owner) and NAME_RE.match(repo)) or ".." in owner + repo:
            raise ValueError("invalid owner or repo name")
        return f"/repos/{owner}/{repo}"

    def _req(self, method: str, url: str, *, write: bool = False, raw: bool = False, **kw):
        token = (self._write if write else self._read)()
        if write and not token:
            raise GitHubError("no GitHub write credential configured (GITHUB_WRITE_TOKEN / GitHub App)")
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        headers.update(kw.pop("headers", {}))
        if token:
            headers["Authorization"] = f"Bearer {token}"
        resp = self._http.request(method, url, headers=headers, **kw)
        if resp.status_code >= 400:
            msg = resp.json().get("message", "") if "json" in resp.headers.get("content-type", "") else ""
            raise GitHubError(f"GitHub {method} {url} -> {resp.status_code} {msg}"[:300])
        return resp.text if raw else resp.json()


def _num(n: int) -> int:
    if not isinstance(n, int) or isinstance(n, bool) or n < 1:
        raise ValueError("number must be a positive integer")
    return n


def _body(text: str) -> str:
    return mask_secrets(text)[:MAX_BODY]


def _annotation(a: dict) -> dict:
    level = a.get("annotation_level", "warning")
    if level not in ANNOTATION_LEVELS:
        raise ValueError(f"annotation_level must be one of {sorted(ANNOTATION_LEVELS)}")
    start = int(a["start_line"])
    end = int(a.get("end_line", start))
    if start < 1 or end < start:
        raise ValueError("annotation line range is invalid")
    return {
        "path": str(a["path"]).replace("\\", "/"),
        "start_line": start,
        "end_line": end,
        "annotation_level": level,
        "message": mask_secrets(str(a["message"]))[:64_000],
        "title": str(a.get("title", ""))[:255],
    }
