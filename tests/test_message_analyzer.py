"""Tests for the message analyzer."""

import unittest

from scam_detector.models import RiskLevel
from scam_detector.message_analyzer import analyze_message


class TestLegitMessages(unittest.TestCase):
    def test_normal_message_is_low(self):
        r = analyze_message("Hi team, meeting moved to 3pm tomorrow. See you there.")
        self.assertLess(r.score, 25)
        self.assertEqual(r.level, RiskLevel.LOW)

    def test_empty_message(self):
        r = analyze_message("")
        self.assertEqual(r.score, 0.0)
        self.assertEqual(r.level, RiskLevel.LOW)


class TestPhishingMessages(unittest.TestCase):
    def test_account_suspended_with_link(self):
        text = ("Dear customer, your account will be suspended immediately! "
                "Click http://paypa1.com/verify to confirm your password and avoid closure.")
        r = analyze_message(text)
        self.assertGreaterEqual(r.score, 60)
        self.assertIn("phishing", r.categories)
        self.assertIn("http://paypa1.com/verify", r.urls)

    def test_otp_request(self):
        text = "Urgent: your bank account is blocked. Send your OTP and card CVV now to unblock."
        r = analyze_message(text)
        self.assertGreaterEqual(r.score, 60)
        self.assertTrue("sensitive data request" in r.categories)

    def test_generic_greeting_flagged(self):
        text = "Dear user, please verify your account details immediately!"
        r = analyze_message(text)
        self.assertTrue(any("Generic greeting" in f.title for f in r.findings))

    def test_legit_link_in_scam_message_still_high(self):
        text = ("Your Apple account has been locked. Tap https://apple.com now to restore "
                "access before it is deleted!")
        r = analyze_message(text)
        # message text is clearly scam even though the link is a trusted domain
        self.assertGreaterEqual(r.score, 60)


class TestScamTypes(unittest.TestCase):
    def test_crypto_scam(self):
        text = ("Invest a small amount of bitcoin today and double your money fast! "
                "Guaranteed returns, risk-free profit within 24 hours.")
        r = analyze_message(text)
        self.assertIn("crypto / investment scam", r.categories)
        self.assertGreaterEqual(r.score, 60)

    def test_lottery_scam(self):
        text = ("Congratulations! You have won a lottery prize. Pay a small fee to claim your reward now.")
        r = analyze_message(text)
        self.assertIn("lottery / prize / advance-fee scam", r.categories)
        self.assertGreaterEqual(r.score, 60)

    def test_gift_card_scam(self):
        text = "URGENT: Buy a Google Play gift card and send the code to unlock your account today!"
        r = analyze_message(text)
        self.assertIn("payment / gift card scam", r.categories)
        self.assertGreaterEqual(r.score, 60)

    def test_tech_support_scam(self):
        text = "Your computer has been infected with a virus. Call our technical support helpline now."
        r = analyze_message(text)
        self.assertIn("tech support scam", r.categories)
        self.assertGreaterEqual(r.score, 30)

    def test_job_scam(self):
        text = "Work from home! Earn money fast, no experience needed. Daily payout guaranteed."
        r = analyze_message(text)
        self.assertIn("job / work-from-home scam", r.categories)

    def test_romance_scam(self):
        text = "My love, I met you on a dating app. Please send me money to help with an emergency."
        r = analyze_message(text)
        self.assertIn("romance scam", r.categories)

    def test_excessive_exclamations(self):
        text = "URGENT!!! Click now!!! Limited time!!! Act now!!! Do it NOW!!!"
        r = analyze_message(text)
        self.assertTrue(any("exclamation" in f.title.lower() for f in r.findings))


class TestUrlExtractionInMessages(unittest.TestCase):
    def test_multiple_urls_captured(self):
        text = "See https://bit.ly/abc and http://arnazon.tk/verify for details."
        r = analyze_message(text)
        self.assertEqual(len(r.urls), 2)
        self.assertEqual(len(r.url_reports), 2)

    def test_no_urls(self):
        r = analyze_message("Just a normal chat with my friend.")
        self.assertEqual(r.urls, [])

    def test_chinese_punctuation_boundary(self):
        text = "点这个链接 http://paypa1.com/verify 确认。"
        r = analyze_message(text)
        self.assertEqual(r.urls, ["http://paypa1.com/verify"])


if __name__ == "__main__":
    unittest.main()
