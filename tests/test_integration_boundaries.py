import os
import unittest
from unittest.mock import patch

from scripts.reviewer import AcpClient, GitHubClient


class IntegrationTests(unittest.TestCase):
    def test_checks_envelope(self):
        client = GitHubClient("test", "owner/repo")
        runs = [{"name": "CI", "conclusion": "success"}]
        with patch.object(client, "get", return_value={"check_runs": runs}):
            self.assertEqual(client.paginate("/repos/owner/repo/commits/abc/check-runs"), runs)

    @patch.dict(os.environ, GITHUB_TOKEN="test", SWE_REVIEW_APP_PRIVATE_KEY="test")
    def test_cli_environment(self):
        client = AcpClient(["devin", "acp"], "model", ".", 60, "test")
        self.assertNotIn("GITHUB_TOKEN", client.env)
        self.assertNotIn("SWE_REVIEW_APP_PRIVATE_KEY", client.env)
