import json

import httpx
import pytest

from mcp_servers.github_mcp.client import GitHubClient, GitHubError

SHA = "a" * 40


class Recorder:
    def __init__(self):
        self.calls: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        path = request.url.path
        if request.method == "GET" and path.endswith("/files"):
            return httpx.Response(
                200, json=[{"filename": "app.py", "status": "modified", "additions": 1, "deletions": 0}]
            )
        if request.method == "GET" and request.headers["accept"] == "application/vnd.github.diff":
            return httpx.Response(200, text="diff --git a/app.py b/app.py\n")
        if request.method == "POST" and path.endswith("/check-runs"):
            return httpx.Response(201, json={"id": 7, "status": "in_progress", "html_url": "u"})
        if request.method == "PATCH":
            body = json.loads(request.content)
            return httpx.Response(200, json={"id": 7, "status": body.get("status", "in_progress"),
                                             "conclusion": body.get("conclusion")})  # fmt: skip
        if path.endswith("/reviews"):
            return httpx.Response(200, json={"id": 9, "state": "APPROVED"})
        return httpx.Response(404, json={"message": "Not Found"})


def client(write: str | None = "w-token") -> tuple[GitHubClient, Recorder]:
    rec = Recorder()
    return GitHubClient(lambda: "r-token", lambda: write, transport=httpx.MockTransport(rec)), rec


def test_reads_use_read_token():
    gh, rec = client()
    assert gh.get_pr_files("org", "repo", 1)["files"][0]["filename"] == "app.py"
    assert "diff --git" in gh.get_pr_diff("org", "repo", 1)["diff"]
    assert all(c.headers["authorization"] == "Bearer r-token" for c in rec.calls)


def test_writes_use_write_token_and_never_fall_back():
    gh, rec = client()
    assert gh.create_check_run("org", "repo", SHA)["check_run_id"] == 7
    assert rec.calls[-1].headers["authorization"] == "Bearer w-token"
    gh_ro, _ = client(write=None)
    with pytest.raises(GitHubError):
        gh_ro.submit_review("org", "repo", 1, "APPROVE", "ok")


def test_annotations_sent_in_chunks_of_50_and_completion_last():
    gh, rec = client()
    anns = [
        {"path": "a.py", "start_line": i, "message": "m", "annotation_level": "failure"}
        for i in range(1, 121)
    ]
    r = gh.update_check_run("org", "repo", 7, "completed", "failure", "t", "s", anns)
    patches = [json.loads(c.content) for c in rec.calls if c.method == "PATCH"]
    assert [len(p["output"]["annotations"]) for p in patches] == [50, 50, 20]
    assert "status" not in patches[0] and patches[-1]["conclusion"] == "failure"
    assert r["conclusion"] == "failure"


def test_review_body_secrets_masked():
    gh, rec = client()
    gh.submit_review("org", "repo", 1, "REQUEST_CHANGES", "found ghp_abcdefghijklmnopqrstuvwx1234567890")
    assert "ghp_abc" not in rec.calls[-1].content.decode()


@pytest.mark.parametrize(
    "call",
    [
        lambda gh: gh.submit_review("org", "repo", 1, "MERGE", "x"),  # invalid event
        lambda gh: gh.get_pr_files("../etc", "repo", 1),  # path injection in owner
        lambda gh: gh.get_pr_files("org", "repo", 0),
        lambda gh: gh.create_check_run("org", "repo", "not-a-sha"),
        lambda gh: gh.update_check_run("org", "repo", 7, "completed", None),  # completed without conclusion
        lambda gh: gh.update_check_run(
            "org",
            "repo",
            7,
            "completed",
            "success",
            annotations=[{"path": "a.py", "start_line": 5, "end_line": 2, "message": "m"}],
        ),
    ],
)
def test_invalid_input_rejected(call):
    gh, rec = client()
    with pytest.raises(ValueError):
        call(gh)
    assert not rec.calls  # nothing reached GitHub
