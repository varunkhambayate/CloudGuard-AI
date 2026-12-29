"""Contract tests. Fixture data is never served by the application."""
import tempfile
import unittest
from pathlib import Path
from cloudguard.core import normalize,validate,save_report,load_report,ScanError

def report(fail=True, severity="HIGH"):
    entries=[{"ID":"KSV-0014","Status":"PASS","Severity":"HIGH"}]
    if fail:
        entries.append({"ID":"KSV-0014","Title":"Root filesystem","Status":"FAIL","Severity":severity,"CauseMetadata":{"StartLine":12}})
    return normalize({"SchemaVersion":2,"Results":[{"Target":"k8s/deploy.yaml","Type":"kubernetes","Misconfigurations":entries}]},"config","actual-project","Version: 0.77.0","HIGH")

class CoreTests(unittest.TestCase):
    def test_blocks_high(self):
        r=report()
        self.assertEqual((r["decision"],r["coverage"],len(r["findings"])),("BLOCK",2,1))
    def test_passes_below_threshold(self):
        self.assertEqual(report(severity="LOW")["decision"],"PASS")
    def test_unknown_blocks(self):
        self.assertEqual(report(severity="INVALID")["decision"],"BLOCK")
    def test_clean_pass(self):
        self.assertEqual(report(False)["decision"],"PASS")
    def test_empty_inconclusive(self):
        self.assertEqual(normalize({"SchemaVersion":2},"config","repo","trivy","HIGH")["decision"],"INCONCLUSIVE")
    def test_exceptions_inconclusive(self):
        r=normalize({"SchemaVersion":2,"Results":[{"Target":"a","Misconfigurations":[{"Status":"EXCEPTION"}]}]},"config","repo","trivy","HIGH")
        self.assertEqual(r["decision"],"INCONCLUSIVE")
    def test_image_inventory(self):
        r=normalize({"SchemaVersion":2,"Results":[{"Target":"image","Packages":[{"Name":"pkg"}],"Vulnerabilities":[{"VulnerabilityID":"CVE-2000-0001","Severity":"CRITICAL","PkgName":"pkg","FixedVersion":"2"}]}]},"image","image","trivy","HIGH")
        self.assertEqual((r["decision"],r["coverage"],r["findings"][0]["fixed"]),("BLOCK",1,"2"))
    def test_invalid_schema(self):
        with self.assertRaises(ScanError): normalize({"SchemaVersion":3},"config","repo","trivy","HIGH")
    def test_tampered_gate(self):
        r=report();r["decision"]="PASS"
        with self.assertRaises(ScanError): validate(r)
    def test_report_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"report.json";r=report();save_report(r,p)
            self.assertEqual(load_report(p),r)
