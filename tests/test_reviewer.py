"""Offline tests for the GitHub PR reviewer workflow and model adapter."""

from __future__ import annotations

import importlib.util
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "reviewer.py"
spec = importlib.util.spec_from_file_location("swe_flash_reviewer", SCRIPT)
reviewer = importlib.util.module_from_spec(spec)
assert spec.loader is not None
sys.modules[spec.name] = reviewer
spec.loader.exec_module(reviewer)


class ReviewTests(unittest.TestCase):
    def test_summary_marker_and_no_write_methods(self) -> None:
        body = reviewer.render_summary(
            head_sha="abc123",
            verdict="NEEDS HUMAN REVIEW",
            findings=[
                {
                    "severity": "high",
                    "file": "src/app.py",
                    "line": 12,
                    "title": "Unsafe input",
                    "evidence": "User input reaches a shell call.",
                    "recommendation": "Validate and quote the input.",
                }
            ],
            ci_summary="CI pending.",
            coverage="1 file reviewed",
        )
        self.assertIn("<!-- swe-flash-pr-reviewer -->", body)
        self.assertIn("src/app.py:12", body)
        self.assertIn("COMMENT", body)
        self.assertNotIn("APPROVE", body)
        self.assertNotIn("REQUEST_CHANGES", body)

    def test_generated_files_are_skipped(self) -> None:
        files = [
            {"filename": "src/app.py", "status": "modified", "patch": "@@ -1 +1 @@\n-old\n+new"},
            {"filename": "package-lock.json", "status": "modified"},
            {"filename": "dist/bundle.js", "status": "added"},
        ]
        selected = reviewer.select_files(files, max_files=10)
        self.assertEqual([item["filename"] for item in selected if item["filename"] != "_metadata"], ["src/app.py"])

    def test_context_budget_truncates_large_patch(self) -> None:
        patch = "@@ -1 +1 @@\n" + ("+" + "x" * 20 + "\n") * 1000
        evidence = reviewer.build_evidence(
            title="Test",
            body="",
            files=[{"filename": "large.py", "status": "modified", "patch": patch}],
            ci_failures=[],
            max_chars=1000,
        )
        self.assertLessEqual(len(evidence), 1000)
        self.assertIn("[TRUNCATED]", evidence)

    def test_dedup_key_changes_for_head_and_ci(self) -> None:
        first = reviewer.dedup_key("abc", "pass")
        second = reviewer.dedup_key("def", "pass")
        third = reviewer.dedup_key("abc", "fail")
        self.assertNotEqual(first, second)
        self.assertNotEqual(first, third)

    def test_acp_client_uses_review_agent_and_model(self) -> None:
        with patch.object(reviewer.subprocess, "Popen") as popen:
            proc = popen.return_value
            proc.communicate.return_value = (
                json.dumps({"jsonrpc": "2.0", "id": 1, "result": {}}).encode(),
                b"",
            )
            lines = iter([
                json.dumps({"jsonrpc": "2.0", "id": 1, "result": {}}) + "\n",
                json.dumps({"jsonrpc": "2.0", "id": 2, "result": {"sessionId": "s1"}}) + "\n",
                json.dumps({"jsonrpc": "2.0", "method": "session/update", "params": {"update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "ok"}}}}) + "\n",
                json.dumps({"jsonrpc": "2.0", "id": 3, "result": {"stopReason": "end_turn"}}) + "\n",
            ])
            class FakeStdout:
                def readline(self):
                    return next(lines, "")
            proc.stdout = FakeStdout()
            proc.stdin = type("Stdin", (), {"write": lambda self, x: None, "flush": lambda self: None, "close": lambda self: None})()
            proc.wait.return_value = 0
            reviewer.AcpClient(
                command=["devin", "acp"],
                model="swe-2-flash-medium",
                cwd="/tmp",
                timeout=1,
                api_key="test",
            ).review("prompt")
        args, kwargs = popen.call_args
        self.assertEqual(args[0][0:2], ["devin", "acp"])
        self.assertIn("--agent-type", args[0])
        self.assertEqual(args[0][args[0].index("--agent-type") + 1], "summarizer")
        self.assertEqual(kwargs["env"]["DEVIN_MODEL"], "swe-2-flash-medium")
        self.assertEqual(kwargs["env"]["WINDSURF_API_KEY"], "test")

    def test_model_output_is_normalized_to_comment_only(self) -> None:
        raw = """```json
{"verdict":"NEEDS HUMAN REVIEW","findings":[{"severity":"medium","file":"src/a.py","line":4,"title":"Race","evidence":"Shared state","recommendation":"Lock it"}],"summary":"One issue"}
```"""
        parsed = reviewer.parse_model_output(raw)
        self.assertEqual(parsed["verdict"], "NEEDS HUMAN REVIEW")
        self.assertEqual(parsed["findings"][0]["severity"], "medium")

    def test_invalid_model_output_fails_closed(self) -> None:
        with self.assertRaises(ValueError):
            reviewer.parse_model_output('{"verdict":"APPROVE","findings":[]}')


if __name__ == "__main__":
    unittest.main()
