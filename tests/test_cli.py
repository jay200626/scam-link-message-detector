"""End-to-end tests for the CLI."""

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run_cli(args):
    return subprocess.run(
        [sys.executable, "-m", "scam_detector", *args],
        cwd=str(ROOT), capture_output=True, text=True, timeout=60,
    )


class TestCli(unittest.TestCase):
    def test_text_analysis_output(self):
        result = run_cli(["Your account will be suspended! Click http://paypa1.com/verify"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("VERDICT", result.stdout)
        self.assertIn("HIGH", result.stdout)

    def test_json_output(self):
        result = run_cli(["--json", "http://paypa1.com/verify"])
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["kind"], "url")
        self.assertGreaterEqual(payload["score"], 60)

    def test_url_flag(self):
        result = run_cli(["--url", "https://github.com"])
        self.assertIn("LOW", result.stdout)

    def test_file_input(self):
        tmp = ROOT / "tests" / "_sample_message.txt"
        tmp.write_text("Urgent! Your bank account is blocked, send OTP now.")
        try:
            result = run_cli(["--file", str(tmp)])
            self.assertTrue("HIGH" in result.stdout or "CRITICAL" in result.stdout)
        finally:
            tmp.unlink(missing_ok=True)

    def test_no_args_shows_help(self):
        result = run_cli([])
        self.assertEqual(result.returncode, 1)
        self.assertIn("usage", result.stdout.lower())

    def test_multiple_inputs(self):
        result = run_cli(["https://github.com", "Hello friend, how are you?"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.count("VERDICT"), 2)


if __name__ == "__main__":
    unittest.main()
