"""Contract checks for the public app; real scan validation is documented separately."""
import importlib.util
import os
from pathlib import Path
import sys
import time
import unittest
from unittest.mock import patch
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("live_demo", ROOT/"live-demo"/"__init__.py",
                     submodule_search_locations=[str(ROOT/"live-demo")])
pkg = importlib.util.module_from_spec(spec)
sys.modules["live_demo"] = pkg
spec.loader.exec_module(pkg)
from live_demo import server

class PublicDemoTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(server.app)
        self.store = server.Demo()
        self.replace = patch.object(server, "demo", self.store)
        self.replace.start()

    def tearDown(self):
        self.client.close()
        self.store.pool.shutdown(wait=True)
        self.replace.stop()

    def test_only_approved_repositories(self):
        config = self.client.get("/api/config").json()
        self.assertEqual({r["id"] for r in config["repositories"]}, {"opspilot", "cloudguard"})
        for value in ("https://example.com", "../private", {}, 123):
            self.assertEqual(self.client.post("/api/scans", json={"repository":value}).status_code,400)

    def test_oversized_and_cross_origin_rejected(self):
        self.assertEqual(self.client.post("/api/scans",json={"repository":"opspilot","x":"a"*1500}).status_code,400)
        self.assertEqual(self.client.post("/api/scans",json={"repository":"opspilot"},
              headers={"Origin":"https://evil.example"}).status_code,403)
        self.assertEqual(self.client.post("/api/scans",content="x").status_code,415)

    def test_daily_bound(self):
        self.store.scan_times.extend([time.monotonic()]*server.MAX_SCANS_DAY)
        self.assertEqual(self.client.post("/api/scans",json={"repository":"opspilot"}).status_code,429)

    def test_ai_cannot_modify_scan(self):
        report={"decision":"BLOCK","findings":[{"id":"KSV-0014","resolution":"Scanner fix"}]}
        self.store.jobs["job"]={"id":"job","started":time.monotonic(),"status":"done","repo":"opspilot",
                                "result":{"report":report},"error":None,"ai":{}}
        with patch.object(server,"provider",return_value=("Cloudflare Workers AI","model")), \
             patch.object(server,"explain",return_value={"model":"model","text":"Advisory text","advisory":True}):
            res=self.client.post("/api/scans/job/explain",json={"finding":0})
            self.assertEqual(res.status_code,200)
            self.assertEqual(report["decision"],"BLOCK")
            self.assertEqual(report["findings"][0]["resolution"],"Scanner fix")
            self.assertEqual(len(self.store.ai_times),1)
            self.client.post("/api/scans/job/explain",json={"finding":0})
            self.assertEqual(len(self.store.ai_times),1)
        self.assertEqual(self.client.post("/api/scans/job/explain",json={"finding":True}).status_code,400)

    def test_no_fake_ai_when_unconfigured(self):
        with patch.object(server, "provider", return_value=(None,None)):
            self.assertFalse(self.client.get("/api/config").json()["ai"]["configured"])
            self.store.jobs["job"]={"id":"job","started":time.monotonic(),"status":"done","repo":"opspilot",
                     "result":{"report":{"findings":[{"id":"KSV-0014"}]}},"error":None,"ai":{}}
            self.assertEqual(self.client.post("/api/scans/job/explain",json={"finding":0}).status_code,503)

if __name__=="__main__":
    unittest.main()
