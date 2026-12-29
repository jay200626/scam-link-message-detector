"""Tests for the auto-dispatch detector and report serialization."""

import json
import unittest

from scam_detector.detector import detect, looks_like_url
from scam_detector.models import RiskLevel


class TestLooksLikeUrl(unittest.TestCase):
    def test_url_true(self):
        self.assertTrue(looks_like_url("https://example.com/path"))
        self.assertTrue(looks_like_url("example.com"))
        self.assertTrue(looks_like_url("http://paypa1.com/verify"))

    def test_not_url(self):
        self.assertFalse(looks_like_url("this is a message with words"))
        self.assertFalse(looks_like_url("https://example.com and more text"))
        self.assertFalse(looks_like_url(""))


class TestDetectDispatch(unittest.TestCase):
    def test_url_input_dispatched_to_url_analyzer(self):
        r = detect("http://paypa1.com/verify")
        self.assertEqual(r.kind, "url")
        self.assertGreaterEqual(r.score, 60)

    def test_message_input_dispatched_to_message_analyzer(self):
        r = detect("Hey, let's meet at the café tomorrow.")
        self.assertEqual(r.kind, "message")
        self.assertEqual(r.level, RiskLevel.LOW)

    def test_empty_input(self):
        r = detect("")
        self.assertEqual(r.score, 0.0)

    def test_report_serializable(self):
        r = detect("Your account will be suspended! Click http://paypa1.com/verify now!")
        d = r.to_dict()
        json.dumps(d)  # must not raise
        self.assertEqual(d["kind"], "message")
        self.assertGreater(d["score"], 0)
        self.assertIn("recommendations", d)


if __name__ == "__main__":
    unittest.main()
