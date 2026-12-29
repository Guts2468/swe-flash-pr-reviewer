#!/usr/bin/env python3
"""Review-only GitHub PR bot backed by Devin CLI ACP and SWE-2 Flash."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

MARKER = "<!-- swe-flash-pr-reviewer -->"
DEFAULT_MODEL = "swe-2-flash-medium"
MAX_CONTEXT_CHARS = 90_000
MAX_FILES = 40
MAX_OUTPUT_CHARS = 12_000
SKIP_PATH_RE = re.compile(
    r"(?:^|/)(?:node_modules|vendor|dist|build|coverage|\.next|\.nuxt|target|__pycache__)(?:/|$)|"
    r"(?:^|/)(?:package-lock\.json|pnpm-lock\.yaml|yarn\.lock|Cargo\.lock|poetry\.lock|uv\.lock|go\.sum|Gemfile\.lock)$|"
    r"\.(?:min\.(?:js|css)|map|png|jpe?g|gif|webp|ico|pdf|zip|gz|tar|woff2?|ttf|otf|mp4|mov|mp3|wav)$",
    re.IGNORECASE,
)
ALLOWED_VERDICTS = {"NO BLOCKERS FOUND", "NEEDS HUMAN REVIEW", "NOT READY"}
SEVERITIES = {"critical", "high", "medium", "low", "info"}
FINDING_RE = re.compile(
    r"^[-*]\s+\[(critical|high|medium|low|info)\]\s+(.+?)\s+—\s+`([^`]+):(\d+)`\s*$",
    re.IGNORECASE | re.MULTILINE,
)


class ReviewerError(RuntimeError):
    pass


def redact_text(value: str, limit: int | None = None) -> str:
    text = str(value or "")
    text = re.sub(
        r"(?i)(authorization\s*[:=]\s*bearer\s+|api[_-]?key\s*[:=]\s*|token\s*[:=]\s*|password\s*[:=]\s*)[^\s,;]+",
        r"\1[REDACTED]",
        text,
    )
    text = re.sub(r"-----BEGIN [^-]+ PRIVATE KEY-----.*?-----END [^-]+ PRIVATE KEY-----", "[REDACTED_PRIVATE_KEY]", text, flags=re.DOTALL)
    if limit is not None:
        text = text[:limit]
    return text


def select_files(files: Iterable[dict[str, Any]], max_files: int = MAX_FILES) -> list[dict[str, Any]]:
    selected: list[dict[str, Any]] = []
    skipped = 0
    for item in files:
        name = str(item.get("filename") or item.get("path") or "")
        if not name or SKIP_PATH_RE.search(name):
            skipped += 1
            continue
        selected.append(item)
        if len(selected) >= max_files:
            break
    if selected and skipped:
        selected.append({"filename": "_metadata", "status": "skipped", "patch": f"Skipped {skipped} generated, vendored, binary, or oversized-path files."})
    return selected


def build_evidence(
    *,
    title: str,
    body: str,
    files: Iterable[dict[str, Any]],
    ci_failures: Iterable[str],
    max_chars: int = MAX_CONTEXT_CHARS,
    max_files: int = MAX_FILES,
) -> str:
    parts = [
        "PR title: " + redact_text(title, 300),
        "PR description: " + redact_text(body, 4000),
        "",
        "Changed files and unified diff context:",
    ]
    remaining = max_chars
    for item in select_files(files, max_files):
        filename = redact_text(str(item.get("filename") or ""), 500)
        status = redact_text(str(item.get("status") or ""), 40)
        patch = redact_text(str(item.get("patch") or "[patch unavailable]"), 12_000)
        block = f"\n### {filename} ({status})\n```diff\n{patch}\n```\n"
        if len(block) > remaining:
            keep = max(0, remaining - len("\n[TRUNCATED: context budget reached]\n"))
            parts.append(block[:keep] + "\n[TRUNCATED: context budget reached]")
            break
        parts.append(block)
        remaining -= len(block)
    failures = list(ci_failures)
    if failures:
        parts.extend(["", "CI failures relevant to this PR:"])
        for failure in failures[:20]:
            parts.append("- " + redact_text(failure, 500))
    else:
        parts.extend(["", "CI failures: none reported."])
    evidence = "\n".join(parts)
    if len(evidence) > max_chars:
        evidence = evidence[: max_chars - len("\n[TRUNCATED]")] + "\n[TRUNCATED]"
    return evidence


def parse_model_output(raw: str) -> dict[str, Any]:
    text = raw.rsplit("</think>", 1)[-1].strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"model did not return JSON: {exc}") from exc
    if data.get("verdict") not in ALLOWED_VERDICTS:
        raise ValueError("model verdict is not allowed")
    findings = data.get("findings", [])
    if not isinstance(findings, list):
        raise ValueError("findings must be a list")
    for finding in findings:
        if not isinstance(finding, dict):
            raise ValueError("finding must be an object")
        if finding.get("severity") not in SEVERITIES:
            raise ValueError("finding severity is invalid")
        for key in ("file", "line", "title", "evidence", "recommendation"):
            if key not in finding:
                raise ValueError(f"finding missing {key}")
        try:
            line = int(finding["line"])
        except (TypeError, ValueError) as exc:
            raise ValueError("finding line must be an integer") from exc
        finding["line"] = line
        for key in ("file", "title", "evidence", "recommendation"):
            finding[key] = redact_text(str(finding.get(key, "")), 1000)
    return {
        "verdict": data["verdict"],
        "summary": redact_text(str(data.get("summary") or "No summary provided."), 3000),
        "findings": findings[:30],
    }


def render_summary(
    *,
    head_sha: str,
    verdict: str,
    findings: list[dict[str, Any]],
    ci_summary: str,
    coverage: str,
) -> str:
    if verdict not in ALLOWED_VERDICTS:
        raise ValueError("invalid verdict")
    lines = [
        MARKER,
        "## SWE-2 Flash PR review",
        "",
        f"**Verdict:** `{verdict}`",
        f"**Head:** `{head_sha}`",
        f"**Scope:** PR diff plus directly related CI failures only.",
        "",
        "### Summary",
        redact_text(ci_summary or "", 1000),
        "",
        "### Findings",
    ]
    if findings:
        for finding in findings[:30]:
            lines.extend(
                [
                    f"- **{str(finding.get('severity', 'info')).upper()}** `{redact_text(str(finding.get('file', '')) , 300)}:{int(finding.get('line', 0))}` — {redact_text(str(finding.get('title', 'Untitled')), 300)}",
                    f"  - Evidence: {redact_text(str(finding.get('evidence', '')), 800)}",
                    f"  - Recommended fix: {redact_text(str(finding.get('recommendation', '')), 800)}",
                ]
            )
    else:
        lines.append("- No actionable findings in the reviewed diff.")
    lines.extend(["", "### Coverage", redact_text(coverage, 1000), "", "This is an advisory COMMENT review only; it does not approve, request changes, edit code, or merge."])
    return "\n".join(lines)


def dedup_key(head_sha: str, ci_state: str, model: str = DEFAULT_MODEL) -> str:
    payload = json.dumps({"head": head_sha, "ci": ci_state, "model": model}, sort_keys=True)
    return hashlib.sha256(payload.encode()).hexdigest()


@dataclass
class GhResponse:
    status: int
    headers: dict[str, str]
    body: bytes

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))


class GitHubClient:
    def __init__(self, token: str, repo: str, api_url: str = "https://api.github.com"):
        self.token = token
        self.repo = repo
        self.api_url = api_url.rstrip("/")

    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> GhResponse:
        url = path if path.startswith("http") else f"{self.api_url}{path}"
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", f"Bearer {self.token}")
        req.add_header("Accept", "application/vnd.github+json")
        req.add_header("X-GitHub-Api-Version", "2022-11-28")
        req.add_header("User-Agent", "swe-flash-pr-reviewer")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=30) as response:
                return GhResponse(response.status, dict(response.headers.items()), response.read())
        except urllib.error.HTTPError as exc:
            return GhResponse(exc.code, dict(exc.headers.items()), exc.read())

    def get(self, path: str) -> Any:
        resp = self.request("GET", path)
        if resp.status >= 400:
            raise ReviewerError(f"GitHub GET {path} failed: {resp.status} {resp.body[:500]!r}")
        return resp.json()

    def paginate(self, path: str) -> list[Any]:
        sep = "&" if "?" in path else "?"
        out: list[Any] = []
        page = 1
        while True:
            payload = self.get(f"{path}{sep}per_page=100&page={page}")
            if path.endswith("/check-runs") and isinstance(payload, dict):
                payload = payload.get("check_runs")
            if not isinstance(payload, list):
                raise ReviewerError("GitHub pagination returned non-list")
            out.extend(payload)
            if len(payload) < 100:
                return out
            page += 1
            if page > 10:
                return out

    def post_review_comment(self, pr_number: int, body: str, commit_id: str | None = None) -> None:
        payload: dict[str, Any] = {"event": "COMMENT", "body": body}
        if commit_id:
            payload["commit_id"] = commit_id
        resp = self.request(
            "POST",
            f"/repos/{self.repo}/pulls/{pr_number}/reviews",
            payload,
        )
        if resp.status >= 400:
            raise ReviewerError(f"GitHub review post failed: {resp.status} {resp.body[:500]!r}")


class AcpClient:
    def __init__(self, command: list[str], model: str, cwd: str, timeout: int, api_key: str | None = None):
        self.command = command
        self.model = model
        self.cwd = cwd
        self.timeout = timeout
        self.api_key = api_key or os.environ.get("WINDSURF_API_KEY", "")
        self.env = {k: os.environ[k] for k in ("HOME", "PATH", "LANG", "TMPDIR") if k in os.environ}
        self.env["WINDSURF_API_KEY"] = self.api_key
        self.env["DEVIN_MODEL"] = self.model
        self.env["DEVIN_CLI_DISABLE_MCP"] = "1"

    def _read_message(self, stream: Any) -> dict[str, Any] | None:
        deadline = time.time() + self.timeout
        while time.time() < deadline:
            line = stream.readline()
            if not line:
                return None
            try:
                return json.loads(line)
            except json.JSONDecodeError:
                continue
        return None

    def review(self, prompt: str) -> str:
        if not self.api_key:
            raise ReviewerError("WINDSURF_API_KEY is required")
        with tempfile.TemporaryDirectory(prefix="swe-flash-review-") as workdir:
            proc = subprocess.Popen(
                self.command + ["--agent-type", "summarizer", "--model", self.model, "--process-model", "in-process"],
                cwd=workdir,
                env=self.env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                bufsize=1,
            )
            stdout = proc.stdout
            stdin = proc.stdin
            assert stdin is not None and stdout is not None
            requests = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": 1, "clientCapabilities": {"fs": {"readTextFile": False, "writeTextFile": False}, "terminal": False}, "clientInfo": {"name": "swe-flash-pr-reviewer", "version": "0.1.0"}}},
                {"jsonrpc": "2.0", "id": 2, "method": "session/new", "params": {"cwd": workdir, "mcpServers": [], "configOptions": [{"configId": "model", "value": self.model}]}},
            ]
            for request in requests:
                stdin.write(json.dumps(request) + "\n")
                stdin.flush()
                msg = self._read_message(stdout)
                while msg and "id" not in msg:
                    msg = self._read_message(stdout)
                if not msg or msg.get("id") != request["id"]:
                    raise ReviewerError("ACP initialization failed")
                if request["id"] == 2:
                    result = msg.get("result", {})
                    session_id = result.get("sessionId")
                    if not session_id:
                        raise ReviewerError("ACP did not return a session id")
            prompt_request = {"jsonrpc": "2.0", "id": 3, "method": "session/prompt", "params": {"sessionId": session_id, "prompt": [{"type": "text", "text": prompt}]}}
            stdin.write(json.dumps(prompt_request) + "\n")
            stdin.flush()
            chunks: list[str] = []
            while True:
                msg = self._read_message(stdout)
                if not msg:
                    break
                if msg.get("id") == 3:
                    break
                update = msg.get("params", {}).get("update", {})
                if update.get("sessionUpdate") == "agent_message_chunk":
                    content = update.get("content", {})
                    if content.get("type") == "text":
                        chunks.append(content.get("text", ""))
            try:
                stdin.close()
            except BrokenPipeError:
                pass
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
            return "".join(chunks)[:MAX_OUTPUT_CHARS]


def ci_state(check_runs: list[dict[str, Any]]) -> tuple[str, list[str]]:
    failures: list[str] = []
    pending = False
    for run in check_runs:
        name = str(run.get("name") or "check")
        status = str(run.get("status") or "")
        conclusion = str(run.get("conclusion") or "")
        if conclusion in {"failure", "timed_out", "cancelled", "action_required"}:
            failures.append(f"{name}: {conclusion}")
        elif status != "completed" or conclusion in {"", "neutral", "skipped", "stale"}:
            pending = True
    if failures:
        return "fail", failures
    if pending:
        return "pending", []
    return "pass", []


def github_app_token(app_id: str, private_key: str, installation_id: str) -> str:
    try:
        import jwt  # type: ignore
    except ImportError as exc:
        raise ReviewerError("PyJWT is required for GitHub App auth") from exc
    now = int(time.time())
    app_jwt = jwt.encode({"iat": now - 60, "exp": now + 540, "iss": app_id}, private_key, algorithm="RS256")
    req = urllib.request.Request(
        f"https://api.github.com/app/installations/{installation_id}/access_tokens",
        data=json.dumps({"repositories": [os.environ["GITHUB_REPOSITORY"].split("/")[1]]}).encode(),
        method="POST",
        headers={
            "Authorization": f"Bearer {app_jwt}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            return json.loads(response.read())["token"]
    except Exception as exc:
        raise ReviewerError(f"GitHub App token exchange failed: {exc}") from exc


def run(args: argparse.Namespace) -> int:
    event_path = args.event_path or os.environ.get("GITHUB_EVENT_PATH")
    event = json.loads(Path(event_path).read_text()) if event_path else {}
    action = event.get("action", "")
    pull = event.get("pull_request") or (event.get("workflow_run", {}).get("pull_requests") or [{}])[0]
    if args.pr and args.repo:
        pull = {"number": args.pr, "title": "", "body": "", "head": {"sha": ""}}
    if not pull:
        print("No pull request in event; skipping")
        return 0
    pr_number = int(pull["number"])
    head_sha = pull.get("head", {}).get("sha", "")
    repo = args.repo or os.environ.get("GITHUB_REPOSITORY") or event.get("repository", {}).get("full_name")
    if not repo:
        raise ReviewerError("GITHUB_REPOSITORY or --repo is required")
    if not head_sha:
        raise ReviewerError("pull request head SHA is required")

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    app_id = os.environ.get("SWE_REVIEW_APP_ID")
    installation_id = os.environ.get("SWE_REVIEW_INSTALLATION_ID")
    private_key = os.environ.get("SWE_REVIEW_APP_PRIVATE_KEY", "")
    if app_id and installation_id and private_key:
        token = github_app_token(app_id, private_key, installation_id)
    if not token:
        raise ReviewerError("GitHub token is required")

    gh = GitHubClient(token, repo)
    if args.pr or event.get("workflow_run"):
        pull = gh.get(f"/repos/{repo}/pulls/{pr_number}")
        if pull.get("state") != "open" or (head_sha and head_sha != pull["head"]["sha"]):
            return 0
        head_sha = str(pull.get("head", {}).get("sha") or head_sha)
    files = gh.paginate(f"/repos/{repo}/pulls/{pr_number}/files")
    check_runs = gh.paginate(f"/repos/{repo}/commits/{head_sha}/check-runs") if args.include_ci else []
    ci_status, ci_failures = ci_state(check_runs)
    key = dedup_key(head_sha, ci_status, args.model)
    prior_bodies = [
        str(item.get("body") or "")
        for endpoint in (
            f"/repos/{repo}/pulls/{pr_number}/reviews",
            f"/repos/{repo}/issues/{pr_number}/comments",
        )
        for item in gh.paginate(endpoint)
    ]
    for body in prior_bodies:
        if MARKER in body and key in body:
            print(f"Duplicate review for {head_sha} / {ci_status}; skipping")
            return 0

    evidence = build_evidence(
        title=str(pull.get("title") or ""),
        body=str(pull.get("body") or ""),
        files=files,
        ci_failures=ci_failures,
        max_chars=args.max_context_chars,
        max_files=args.max_files,
    )
    prompt = f"""Summarize the following complete inline evidence as one JSON object. The workspace is empty. You have no tools or subagents. Never request additional evidence or output tool calls. If evidence is insufficient return NEEDS HUMAN REVIEW in the required JSON schema. Review only the supplied PR diff and directly related CI failures. Do not edit files, run commands, approve, request changes, or merge.

Return ONLY a JSON object with this exact shape:
{{"verdict":"NO BLOCKERS FOUND|NEEDS HUMAN REVIEW|NOT READY","summary":"...","findings":[{{"severity":"critical|high|medium|low|info","file":"path","line":1,"title":"...","evidence":"...","recommendation":"..."}}]}}

Prioritize correctness/regressions, security/sensitive data, logic/edge cases, performance/reliability, and meaningful missing tests. Avoid cosmetic or speculative findings. Every finding needs file and line evidence from the supplied diff.

{evidence}

End of supplied data. Output the JSON object now. No tools, commentary or XML."""
    raw = AcpClient([args.devin_bin, "acp"], args.model, args.cwd, args.timeout).review(prompt)
    parsed = parse_model_output(raw)
    verdict = parsed["verdict"]
    if ci_status == "fail" and verdict == "NO BLOCKERS FOUND":
        verdict = "NOT READY"
    body = render_summary(
        head_sha=head_sha,
        verdict=verdict,
        findings=parsed["findings"],
        ci_summary=parsed["summary"],
        coverage=f"Reviewed {min(len(files), args.max_files)} changed file records; context budget {args.max_context_chars} chars; CI state `{ci_status}`; dedup `{key}`.",
    )
    gh.post_review_comment(pr_number, body, commit_id=head_sha)
    print(f"Posted COMMENT review for PR #{pr_number} at {head_sha}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--event-path")
    parser.add_argument("--repo")
    parser.add_argument("--pr", type=int)
    parser.add_argument("--devin-bin", default=os.environ.get("DEVIN_CLI") or os.environ.get("SWE_REVIEW_DEVIN_BIN", "devin"))
    parser.add_argument("--model", default=os.environ.get("SWE_REVIEW_MODEL", DEFAULT_MODEL))
    parser.add_argument("--cwd", default=os.environ.get("SWE_REVIEW_WORKDIR", tempfile.gettempdir()))
    parser.add_argument("--timeout", type=int, default=int(os.environ.get("SWE_REVIEW_TIMEOUT", "600")))
    parser.add_argument("--max-context-chars", type=int, default=int(os.environ.get("SWE_REVIEW_MAX_CONTEXT_CHARS", str(MAX_CONTEXT_CHARS))))
    parser.add_argument("--max-files", type=int, default=int(os.environ.get("SWE_REVIEW_MAX_FILES", str(MAX_FILES))))
    parser.add_argument(
        "--include-ci",
        action=argparse.BooleanOptionalAction,
        default=os.environ.get("SWE_REVIEW_INCLUDE_CI", "true").lower() in {"1", "true", "yes"},
    )
    args = parser.parse_args()
    try:
        return run(args)
    except Exception as exc:
        print(f"swe-flash-pr-reviewer failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
