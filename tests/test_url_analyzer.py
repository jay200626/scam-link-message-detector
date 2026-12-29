"""Tests for the URL analyzer."""

import unittest

from scam_detector.models import RiskLevel
from scam_detector.url_analyzer import analyze_url, _extract_urls, _is_ip_host


class TestTrustedUrls(unittest.TestCase):
    def test_google_is_low_risk(self):
        r = analyze_url("https://www.google.com/search?q=hello")
        self.assertLess(r.score, 20)
        self.assertEqual(r.level, RiskLevel.LOW)

    def test_github_is_low_risk(self):
        r = analyze_url("https://github.com/torvalds/linux")
        self.assertLess(r.score, 20)
        self.assertEqual(r.level, RiskLevel.LOW)

    def test_subdomain_of_trusted(self):
        r = analyze_url("https://mail.google.com/mail")
        self.assertEqual(r.level, RiskLevel.LOW)


class TestScamUrls(unittest.TestCase):
    def test_leet_paypal_impersonation(self):
        r = analyze_url("http://paypa1.com/verify")
        self.assertGreaterEqual(r.score, 60)
        self.assertTrue(any("Brand impersonation" in f.title for f in r.findings))

    def test_hyphenated_brand(self):
        r = analyze_url("https://pay-pal-security-update.com")
        self.assertTrue(any("impersonation" in f.title.lower() or "typosquat" in f.title.lower()
                            for f in r.findings))

    def test_typosquatted_amazon(self):
        r = analyze_url("http://amazn-secure-login.top")
        self.assertGreaterEqual(r.score, 60)
        self.assertTrue(any("Typosquatted" in f.title for f in r.findings))

    def test_suspicious_tld(self):
        r = analyze_url("https://some-random-shop.tk")
        self.assertTrue(any("Suspicious top-level domain" in f.title for f in r.findings))

    def test_ip_address_host(self):
        r = analyze_url("http://192.168.66.66/verify-account")
        self.assertTrue(any("IP address" in f.title for f in r.findings))
        self.assertGreater(r.score, 30)

    def test_ipv6_host(self):
        r = analyze_url("http://[2001:db8::1]/login")
        self.assertTrue(any("IP address" in f.title for f in r.findings))

    def test_userinfo_trick(self):
        r = analyze_url("https://google.com@evil-phish.com/")
        self.assertTrue(any("Userinfo" in f.title for f in r.findings))

    def test_encoded_at(self):
        r = analyze_url("https://evil.com%40paypal.com.xyz/confirm")
        self.assertTrue(any("Encoded '@'" in f.title for f in r.findings))

    def test_punycode(self):
        r = analyze_url("https://xn--ppypal-x7a.com/login")
        self.assertTrue(any("Punycode" in f.title for f in r.findings))

    def test_blacklist_domain(self):
        r = analyze_url("http://secure-paypal-login.com/")
        self.assertGreaterEqual(r.score, 80)
        self.assertTrue(any("blacklist" in f.title.lower() or "Listed" in f.title
                            for f in r.findings))

    def test_blacklist_subdomain(self):
        r = analyze_url("http://mail.paypal-account-update.com/")
        self.assertTrue(any("Listed scam domain" in f.title for f in r.findings))

    def test_path_keywords(self):
        r = analyze_url("https://example.com/account/verify/update-password")
        self.assertTrue(any("keywords" in f.title.lower() for f in r.findings))

    def test_http_scheme_flagged(self):
        r = analyze_url("http://example.com")
        self.assertTrue(any("Unencrypted" in f.title for f in r.findings))

    def test_https_no_scheme_flag(self):
        r = analyze_url("https://example.com")
        self.assertFalse(any("Unencrypted" in f.title for f in r.findings))

    def test_shortener(self):
        r = analyze_url("https://bit.ly/3xYzAbC")
        self.assertTrue(any("shortener" in f.title.lower() for f in r.findings))

    def test_malformed_url(self):
        r = analyze_url("http://[::1")
        self.assertGreater(r.score, 0)

    def test_empty_url(self):
        r = analyze_url("")
        self.assertEqual(r.level, RiskLevel.LOW)
        self.assertEqual(r.score, 0.0)

    def test_bare_domain_gets_scheme(self):
        r = analyze_url("paypa1.com/verify")
        self.assertTrue(any("Brand impersonation" in f.title for f in r.findings))


class TestHelpers(unittest.TestCase):
    def test_ip_detection(self):
        self.assertTrue(_is_ip_host("192.168.0.1"))
        self.assertFalse(_is_ip_host("google.com"))

    def test_extract_urls(self):
        text = "Visit https://bit.ly/abc and www.example.com, thanks!"
        urls = _extract_urls(text)
        self.assertEqual(urls, ["https://bit.ly/abc", "www.example.com"])

    def test_extract_urls_strips_trailing_punct(self):
        urls = _extract_urls("Check this: https://example.com/path?q=1.")
        self.assertEqual(urls, ["https://example.com/path?q=1"])


if __name__ == "__main__":
    unittest.main()
