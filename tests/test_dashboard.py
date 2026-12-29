import tempfile
import unittest
from pathlib import Path
from fastapi.testclient import TestClient
from cloudguard.dashboard import create_app
from test_core import report

class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.db=Path(self.temp.name)/"reports.sqlite3"
        self.token="a"*42
        self.client=TestClient(create_app(self.db,self.token),base_url="http://127.0.0.1:8090")
        self.auth=("cloudguard",self.token)
    def tearDown(self):
        self.client.close()
        self.temp.cleanup()
    def test_health_and_auth(self):
        self.assertEqual(self.client.get("/health").status_code,200)
        self.assertEqual(self.client.get("/api/reports").status_code,401)
        self.assertEqual(self.client.get("/",auth=self.auth).status_code,200)
    def test_import_persistence(self):
        r=report()
        self.assertEqual(self.client.post("/api/reports",json=r,auth=self.auth).status_code,200)
        with TestClient(create_app(self.db,self.token),base_url="http://127.0.0.1:8090") as c:
            self.assertEqual(c.get("/api/reports/"+r["id"],auth=self.auth).json(),r)
    def test_tampered_report_rejected(self):
        r=report();r["decision"]="PASS"
        self.assertEqual(self.client.post("/api/reports",json=r,auth=self.auth).status_code,422)
    def test_wrong_origin_rejected(self):
        self.assertEqual(self.client.post("/api/reports",json=report(),auth=self.auth,headers={"Origin":"http://evil.example"}).status_code,403)
    def test_evidence_cannot_be_overwritten(self):
        r=report();self.client.post("/api/reports",json=r,auth=self.auth)
        r["target"]="different"
        self.assertEqual(self.client.post("/api/reports",json=r,auth=self.auth).status_code,409)
    def test_ai_annotation_update(self):
        r=report();self.client.post("/api/reports",json=r,auth=self.auth)
        r["explanations"]["0"]={"model":"local","text":"Unverified advice"}
        self.assertEqual(self.client.post("/api/reports",json=r,auth=self.auth).status_code,200)
        self.assertEqual(self.client.get("/api/reports/"+r["id"],auth=self.auth).json()["decision"],"BLOCK")
