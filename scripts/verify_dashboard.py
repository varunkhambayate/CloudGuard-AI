"""Verify the deployed dashboard using an actual CloudGuard scan report."""
import argparse
import base64
import json
from pathlib import Path
import time
import urllib.request

parser=argparse.ArgumentParser()
parser.add_argument("report",type=Path)
parser.add_argument("--read-only",action="store_true",help="Verify report after dashboard restart without re-importing")
args=parser.parse_args()
token=Path(".cloudguard/token").read_text().strip()
auth="Basic "+base64.b64encode(("cloudguard:"+token).encode()).decode()
url="http://127.0.0.1:8090"
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
report=json.loads(args.report.read_text())
for _ in range(60):
    try:
        with opener.open(url+"/health",timeout=2) as res:
            assert json.load(res)["status"]=="ok"
        break
    except OSError:
        time.sleep(1)
else:
    raise SystemExit("Dashboard health check did not succeed")
if not args.read_only:
    request=urllib.request.Request(url+"/api/reports",data=args.report.read_bytes(),
                                   headers={"Authorization":auth,"Content-Type":"application/json"})
    with opener.open(request,timeout=10) as res:
        assert json.load(res)["id"]==report["id"]
request=urllib.request.Request(url+"/api/reports/"+report["id"],headers={"Authorization":auth})
with opener.open(request,timeout=10) as res:
    assert json.load(res)==report
print("PASS: live dashboard returned exact persisted real scan report:",report["id"])
