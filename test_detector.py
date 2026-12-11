
import unittest

from detector import analyze_url


class TestPhishGuardDetector(unittest.TestCase):

    # Test 1: Normal URL
    def test_normal_url(self):

        result = analyze_url("https://google.com")

        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["risk_level"], "Low Risk")

    # Test 2: IP address detection
    def test_ip_address_detection(self):

        result = analyze_url("http://192.0.2.10")

        self.assertIn(
            "IP address",
            result["detection_details"][0]["reason"]
        )

        self.assertEqual(result["risk_score"], 30)

    # Test 3: Suspicious @ in URL path
    def test_at_symbol_in_path(self):

        result = analyze_url(
            "http://192.0.2.10/login@verify-account.tk"
        )

        reasons = [
            item["reason"]
            for item in result["detection_details"]
        ]

        self.assertTrue(
            any("@ " in reason or "path contains @" in reason
                for reason in reasons)
        )

    # Test 4: High-risk URL classification
    def test_high_risk_url(self):

        result = analyze_url(
            "http://192.0.2.10/login@verify-account.tk"
        )

        self.assertEqual(result["risk_score"], 55)
        self.assertEqual(result["risk_level"], "High Risk")

    # Test 5: Second high-risk test URL
    def test_second_high_risk_url(self):

        result = analyze_url(
            "http://192.0.2.10/login@secure-account-verify.tk"
        )

        self.assertEqual(result["risk_score"], 55)
        self.assertEqual(result["risk_level"], "High Risk")

    # Test 6: Empty URL
    def test_empty_url(self):

        with self.assertRaises(ValueError):
            analyze_url("")

    # Test 7: Unsupported protocol
    def test_unsupported_protocol(self):

        with self.assertRaises(ValueError):
            analyze_url("ftp://example.com")

    # Test 8: Invalid port
    def test_invalid_port(self):

        with self.assertRaises(ValueError):
            analyze_url("https://example.com:99999")


if __name__ == "__main__":
    unittest.main()
