import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import api_abuse_detection_analyzer as m

ROOT = Path(__file__).resolve().parents[1]
GOOD_CONTROLS = {"mfa_enforced": True, "bot_management": True,
                 "object_authorization_tests": True, "centralized_logging": True,
                 "alerting": True}


def ep(path="/api/items", **over):
    e = {"path": path, "method": "GET", "requests": 1000, "unique_ips": 400,
         "not_found": 10, "forbidden": 5, "distinct_object_ids": 300,
         "distinct_user_agents": 120, "avg_response_bytes": 4000,
         "rate_limit_hits": 3, "rate_limit_enforced": True}
    e.update(over)
    return e


def patterns(r):
    return {f["pattern"] for f in r["findings"]}


class TestDetection(unittest.TestCase):
    def test_clean_traffic_scores_100(self):
        r = m.analyze({"controls": GOOD_CONTROLS, "endpoints": [ep()]})
        self.assertEqual(r["score"], 100)
        self.assertEqual(r["verdict"], "CLEAN")

    def test_credential_stuffing_detected(self):
        login = ep("/api/login", method="POST", requests=20000, unique_ips=8000,
                   auth_failures=9000, auth_successes=3000)
        r = m.analyze({"controls": GOOD_CONTROLS, "endpoints": [login]})
        self.assertIn("credential_stuffing", patterns(r))

    def test_stuffing_with_success_after_failures_is_critical(self):
        login = ep("/api/login", method="POST", requests=20000, unique_ips=8000,
                   auth_failures=9000, auth_successes=3000, success_after_failures=12)
        r = m.analyze({"controls": GOOD_CONTROLS, "endpoints": [login]})
        f = [x for x in r["findings"] if x["pattern"] == "credential_stuffing"][0]
        self.assertEqual(f["severity"], "critical")

    def test_password_spraying_detected(self):
        login = ep("/api/login", method="POST", requests=5000, unique_ips=3000,
                   auth_failures=800, auth_successes=3200)
        r = m.analyze({"controls": GOOD_CONTROLS, "endpoints": [login]})
        self.assertIn("password_spraying", patterns(r))

    def test_bola_probing_detected(self):
        orders = ep("/api/orders/{id}", requests=8000, distinct_object_ids=6000,
                    forbidden=1500, not_found=900)
        r = m.analyze({"controls": GOOD_CONTROLS, "endpoints": [orders]})
        self.assertIn("bola_probing", patterns(r))

    def test_enumeration_detected(self):
        r = m.analyze({"controls": GOOD_CONTROLS,
                       "endpoints": [ep("/api/x", requests=4000, not_found=2000, distinct_object_ids=10)]})
        self.assertIn("endpoint_enumeration", patterns(r))

    def test_scraping_detected(self):
        r = m.analyze({"controls": GOOD_CONTROLS,
                       "endpoints": [ep("/api/catalog", requests=200000, unique_ips=40,
                                        distinct_user_agents=2, rate_limit_hits=500)]})
        self.assertIn("scraping", patterns(r))

    def test_resource_abuse_detected(self):
        r = m.analyze({"controls": GOOD_CONTROLS,
                       "endpoints": [ep("/api/export", requests=5000, avg_response_bytes=5_000_000)]})
        self.assertIn("resource_abuse", patterns(r))

    def test_missing_rate_limiting_detected(self):
        r = m.analyze({"controls": GOOD_CONTROLS,
                       "endpoints": [ep("/api/search", requests=50000, rate_limit_enforced=False,
                                        rate_limit_hits=0, distinct_user_agents=900)]})
        self.assertIn("missing_rate_limiting", patterns(r))

    def test_deprecated_endpoint_traffic_detected(self):
        r = m.analyze({"controls": GOOD_CONTROLS, "endpoints": [ep("/api/v1/items", deprecated=True)]})
        self.assertIn("deprecated_endpoint_traffic", patterns(r))

    def test_sensitive_flow_abuse_detected(self):
        r = m.analyze({"controls": GOOD_CONTROLS,
                       "endpoints": [ep("/api/checkout", method="POST", requests=20000,
                                        business_critical=True, forbidden=1500, not_found=800,
                                        distinct_object_ids=50, distinct_user_agents=800)]})
        self.assertIn("sensitive_flow_abuse", patterns(r))

    def test_global_control_gaps_flagged_only_with_findings(self):
        login = ep("/api/login", method="POST", requests=20000, unique_ips=8000,
                   auth_failures=9000, auth_successes=3000)
        r = m.analyze({"endpoints": [login]})
        self.assertIn("mfa_not_enforced", patterns(r))
        self.assertIn("no_alerting", patterns(r))
        clean = m.analyze({"endpoints": [ep()]})
        self.assertEqual(clean["findings"], [])

    def test_every_finding_has_owasp_and_fix(self):
        login = ep("/api/login", method="POST", requests=20000, unique_ips=8000,
                   auth_failures=9000, auth_successes=3000, success_after_failures=3)
        r = m.analyze({"endpoints": [login]})
        for f in r["findings"]:
            self.assertTrue(f["owasp_api_top10_2023"].startswith("API"))
            self.assertTrue(f["fix"])

    def test_score_floors_at_zero(self):
        bad = [ep(f"/api/login{i}", method="POST", requests=20000, unique_ips=8000,
                  auth_failures=9000, auth_successes=3000, success_after_failures=5,
                  rate_limit_enforced=False) for i in range(8)]
        self.assertEqual(m.analyze({"endpoints": bad})["score"], 0)

    def test_metrics_ratios(self):
        mm = m.metrics(ep(requests=1000, not_found=100, forbidden=50, unique_ips=250))
        self.assertEqual(mm["probe_rate"], 0.15)
        self.assertEqual(mm["requests_per_ip"], 4.0)


class TestValidation(unittest.TestCase):
    def test_path_must_start_with_slash(self):
        with self.assertRaises(m.InputError):
            m.analyze({"endpoints": [ep("api/items")]})

    def test_duplicate_endpoint_rejected(self):
        with self.assertRaises(m.InputError):
            m.analyze({"endpoints": [ep(), ep()]})

    def test_negative_requests_rejected(self):
        with self.assertRaises(m.InputError):
            m.analyze({"endpoints": [ep(requests=-5)]})

    def test_unknown_field_rejected(self):
        e = ep(); e["surprise"] = 1
        with self.assertRaises(m.InputError):
            m.analyze({"endpoints": [e]})

    def test_empty_endpoints_rejected(self):
        with self.assertRaises(m.InputError):
            m.analyze({"endpoints": []})


class TestCli(unittest.TestCase):
    def run_cli(self, data, *extra):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump(data, fh); path = fh.name
        return subprocess.run([sys.executable, str(ROOT / "api_abuse_detection_analyzer.py"),
                               path, *extra], capture_output=True, text=True)

    def test_cli_text_json_csv(self):
        data = {"controls": GOOD_CONTROLS, "endpoints": [ep()]}
        p = self.run_cli(data); self.assertIn("CLEAN", p.stdout)
        p = self.run_cli(data, "--format", "json")
        self.assertEqual(json.loads(p.stdout)["score"], 100)
        p = self.run_cli(data, "--format", "csv")
        self.assertTrue(p.stdout.startswith("severity,pattern,endpoint"))

    def test_cli_fail_below(self):
        login = ep("/api/login", method="POST", requests=20000, unique_ips=8000,
                   auth_failures=9000, auth_successes=3000, success_after_failures=9)
        self.assertEqual(self.run_cli({"endpoints": [login]}, "--fail-below", "80").returncode, 1)
        self.assertEqual(self.run_cli({"controls": GOOD_CONTROLS, "endpoints": [ep()]},
                                      "--fail-below", "80").returncode, 0)

    def test_cli_missing_file_exit_2(self):
        p = subprocess.run([sys.executable, str(ROOT / "api_abuse_detection_analyzer.py"),
                            "/nonexistent.json"], capture_output=True, text=True)
        self.assertEqual(p.returncode, 2)

    def test_examples_exist_and_score_in_order(self):
        scores = {}
        for name in ("strong", "mixed", "weak"):
            data = json.loads((ROOT / "examples" / f"sample-{name}.json").read_text())
            scores[name] = m.analyze(data)["score"]
        self.assertGreater(scores["strong"], scores["mixed"])
        self.assertGreater(scores["mixed"], scores["weak"])


if __name__ == "__main__":
    unittest.main()
