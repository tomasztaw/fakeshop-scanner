import unittest

from scorer import evaluate_risk


class TestEvaluateRisk(unittest.TestCase):
    def _base_inputs(self) -> dict:
        """Bazowe, neutralne dane wejściowe dla poprawnej strony."""
        return {
            "age_days": 400,
            "ssl_info": {"reachable": True, "valid": True},
            "dns_records": {"A": ["93.184.216.34"], "MX": ["10 mail.example.com"], "NS": ["ns1.example.com"]},
            "urlhaus_result": {"status": "clean"},
            "web_info": {
                "reachable": True,
                "status_code": 200,
                "signals": [],
            },
        }

    def test_low_risk_for_established_clean_domain(self) -> None:
        inputs = self._base_inputs()
        result = evaluate_risk(**inputs)

        self.assertEqual(result["level"], "LOW RISK")
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["reasons"], [])

    def test_high_risk_for_young_domain_and_urlhaus_hit(self) -> None:
        inputs = self._base_inputs()
        inputs["age_days"] = 5
        inputs["urlhaus_result"] = {"status": "found", "threat": "malware_download"}

        result = evaluate_risk(**inputs)

        self.assertEqual(result["level"], "HIGH RISK")
        self.assertGreaterEqual(result["score"], 60)
        self.assertEqual(len(result["reasons"]), 2)

    def test_score_is_capped_at_100(self) -> None:
        inputs = self._base_inputs()
        inputs["age_days"] = 2
        inputs["urlhaus_result"] = {"status": "found", "threat": "phishing"}
        inputs["ssl_info"] = {"reachable": True, "valid": False}
        inputs["dns_records"] = {"A": [], "MX": [], "NS": []}
        inputs["web_info"] = {
            "reachable": True,
            "status_code": 200,
            "signals": [
                "Brak oczywistych odwołań do Impressum / regulaminu / polityki prywatności",
                "Brak widocznych danych kontaktowych lub adresu e-mail",
                "W treści strony pojawiają się wzmianki o kryptowalutach",
            ],
        }

        result = evaluate_risk(**inputs)

        self.assertEqual(result["score"], 100)
        self.assertEqual(result["level"], "HIGH RISK")

    def test_http_403_does_not_add_content_signals(self) -> None:
        inputs = self._base_inputs()
        inputs["web_info"] = {
            "reachable": True,
            "status_code": 403,
            "signals": [
                "Brak oczywistych odwołań do Impressum / regulaminu / polityki prywatności",
                "Brak widocznych danych kontaktowych lub adresu e-mail",
            ],
        }

        result = evaluate_risk(**inputs)

        self.assertEqual(result["score"], 0)
        self.assertEqual(result["level"], "LOW RISK")


if __name__ == "__main__":
    unittest.main()