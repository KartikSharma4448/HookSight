"""Automated API & heuristic tests for HookSight."""
import os
import tempfile
import unittest

os.environ["HOOKSIGHT_DB_PATH"] = os.path.join(tempfile.gettempdir(), "hooksight_test.db")

from fastapi.testclient import TestClient  # noqa: E402
from backend.database import init_db  # noqa: E402
from backend.main import app  # noqa: E402


class TestHookSightAPI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.path.exists(os.environ["HOOKSIGHT_DB_PATH"]):
            os.remove(os.environ["HOOKSIGHT_DB_PATH"])
        init_db(os.environ["HOOKSIGHT_DB_PATH"])
        cls.client = TestClient(app)

    def test_health(self):
        r = self.client.get("/api/health")
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(body["status"], "ok")
        self.assertTrue(body["connectors"]["heuristics"])

    def test_scan_safe_url(self):
        r = self.client.post("/api/scan", json={"url": "https://www.github.com/login", "deep_scan": False})
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(body["verdict"], "SAFE")
        self.assertLess(body["score"], 20)
        self.assertEqual(body["hostParts"]["registrable"], "github.com")

    def test_scan_phishing_subdomain_spoof(self):
        r = self.client.post(
            "/api/scan",
            json={"url": "http://accounts.google.com.security-check.xyz/signin/v2?redirect=https://evil.top", "deep_scan": False},
        )
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(body["verdict"], "HIGH")
        self.assertGreaterEqual(body["score"], 80)
        self.assertEqual(body["hostParts"]["registrable"], "security-check.xyz")

    def test_scan_typosquat(self):
        r = self.client.post(
            "/api/scan",
            json={"url": "https://paypa1-secure-verify.com/account/update", "deep_scan": False},
        )
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(body["verdict"], "HIGH")

    def test_bulk_scan_and_history(self):
        r = self.client.post(
            "/api/scan/bulk",
            json={"urls": ["https://github.com", "https://xn--pple-43d.com/icloud/billing"], "deep_scan": False},
        )
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertEqual(body["summary"]["total"], 2)

        hist = self.client.get("/api/history?limit=10")
        self.assertEqual(hist.status_code, 200)
        self.assertGreaterEqual(len(hist.json()["items"]), 2)

    def test_report_and_quiz_persistence(self):
        rep = self.client.post("/api/report", json={"url": "http://evil-login.xyz/bank", "notes": "SMS lure"})
        self.assertEqual(rep.status_code, 200)
        self.assertEqual(rep.json()["status"], "reported")

        qz = self.client.post("/api/quiz/submit", json={"score": 5, "total": 6, "best_streak": 4})
        self.assertEqual(qz.status_code, 200)
        self.assertEqual(qz.json()["stats"]["attempts"], 1)

    def test_frontend_served(self):
        r = self.client.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn("HookSight", r.text)


if __name__ == "__main__":
    unittest.main()
