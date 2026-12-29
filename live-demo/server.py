"""Restricted public API, separate from the private Kubernetes dashboard."""
from collections import deque
from concurrent.futures import ThreadPoolExecutor
import json
import logging
from pathlib import Path
import threading
import time
import uuid
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from starlette.concurrency import run_in_threadpool

from .scanner import APPROVED, PublicError, run_scan
from .discovery import parse_repo_url
from .ai import provider, explain

WEB = Path(__file__).parent / "web"
LOG = logging.getLogger("cloudguard.public")
MAX_JOBS = 12
JOB_TTL = 3600
MAX_SCANS_DAY = 16
MAX_AI_DAY = 24


class Demo:
    def __init__(self):
        self.lock = threading.Lock()
        self.pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="trivy-public")
        self.jobs = {}
        self.scan_times = deque()
        self.ai_times = deque()
        self.busy = False

    def prune(self, now, make_room=False):
        for records in (self.scan_times, self.ai_times):
            while records and now - records[0] >= 86400:
                records.popleft()
        for key in list(self.jobs):
            j = self.jobs[key]
            if j["status"] in ("done", "error") and now - j["started"] >= JOB_TTL:
                del self.jobs[key]
        while make_room and len(self.jobs) >= MAX_JOBS:
            old = next((k for k, j in self.jobs.items() if j["status"] in ("done", "error")), None)
            if not old:
                break
            del self.jobs[old]

    def start(self, repo, repo_url=None):
        custom_repo = None
        if repo == "custom":
            try:
                custom_repo = parse_repo_url(repo_url)
            except PublicError as e:
                return 400, {"error": str(e)}
        elif not isinstance(repo, str) or repo not in APPROVED or repo_url is not None:
            return 400, {"error": "Select an approved repository or enter a public GitHub URL."}
        now = time.monotonic()
        with self.lock:
            if self.busy:
                return 429, {"error": "Another live operation is running. Please retry shortly."}
            self.prune(now, make_room=True)
            if len(self.scan_times) >= MAX_SCANS_DAY:
                return 429, {"error": "The public demo reached its daily scan limit. Try tomorrow."}
            if self.scan_times and now-self.scan_times[-1] < 15:
                return 429, {"error": "Please wait at least 15 seconds between live scans."}
            self.busy = True
            self.scan_times.append(now)
            job_id = uuid.uuid4().hex
            self.jobs[job_id] = {"id": job_id, "status": "running", "repo": repo,
                                 "started": now, "result": None, "ai": {}, "error": None}
            self.pool.submit(self.run, job_id, repo, custom_repo)
        return 202, {"id": job_id, "status": "running"}

    def run(self, job_id, repo, custom_repo=None):
        try:
            result = run_scan(repo, custom_repo)
            updates = {"status": "done", "result": result}
        except PublicError as e:
            updates = {"status": "error", "error": str(e)}
        except Exception:
            LOG.exception("Unexpected public scan error")
            updates = {"status": "error", "error": "The scan could not complete. No passing gate was issued."}
        with self.lock:
            self.jobs[job_id].update(updates)
            self.busy = False

    def get(self, job_id):
        with self.lock:
            j = self.jobs.get(job_id)
            if not j or time.monotonic() - j["started"] > JOB_TTL:
                return 404, {"error": "Scan session expired or not found. Run a new scan."}
            return 200, {k: v for k, v in j.items() if k != "started"}

    def generate(self, job_id, index):
        if type(index) is not int or index < 0:
            return 400, {"error": "Select a valid finding."}
        with self.lock:
            j = self.jobs.get(job_id)
            if not j or time.monotonic() - j["started"] > JOB_TTL or j["status"] != "done":
                return 404, {"error": "Completed scan not found."}
            findings = j["result"]["report"]["findings"]
            if index >= len(findings):
                return 400, {"error": "Select a valid finding."}
            key = str(index)
            if key in j["ai"]:
                return 200, j["ai"][key]
            if not provider()[0]:
                return 503, {"error": "AI is not configured on this server."}
            if self.busy:
                return 429, {"error": "Another operation is running. Try again shortly."}
            self.prune(time.monotonic())
            # Recheck expiration after pruning.
            if job_id not in self.jobs:
                return 404, {"error": "Scan session expired. Run a new scan."}
            if len(self.ai_times) >= MAX_AI_DAY or len(j["ai"]) >= 3:
                return 429, {"error": "The public demo has reached its AI explanation allowance."}
            self.ai_times.append(time.monotonic())
            self.busy = True
            finding = findings[index].copy()
        try:
            answer = explain(finding)
            with self.lock:
                j["ai"][key] = answer
            return 200, answer
        except PublicError as e:
            return 503, {"error": str(e)}
        except Exception:
            LOG.exception("Unexpected model error")
            return 503, {"error": "AI explanation unavailable. No substitute was generated."}
        finally:
            with self.lock:
                self.busy = False


app = FastAPI(title="CloudGuard Live Demo", docs_url=None, redoc_url=None, openapi_url=None)
demo = Demo()


@app.middleware("http")
async def safety(request: Request, call_next):
    if request.method == "POST":
        origin = request.headers.get("origin")
        host = request.headers.get("host")
        if (request.headers.get("sec-fetch-site") == "cross-site"
                or origin and (urlsplit(origin).scheme not in ("http", "https")
                               or urlsplit(origin).netloc != host)):
            return JSONResponse({"error": "Cross-origin mutation rejected."}, status_code=403)
        if request.headers.get("content-type", "").split(";")[0] != "application/json":
            return JSONResponse({"error": "Only JSON requests are accepted."}, status_code=415)
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = ("default-src 'self'; script-src 'self'; style-src 'self'; "
        "connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
    return response


async def body(request):
    data = bytearray()
    async for chunk in request.stream():
        if len(data) + len(chunk) > 1024:
            raise PublicError("Request too large.")
        data.extend(chunk)
    try:
        obj = json.loads(data)
        if not isinstance(obj, dict):
            raise ValueError()
        return obj
    except (ValueError, RecursionError):
        raise PublicError("Invalid JSON request.") from None


@app.get("/")
def index():
    return FileResponse(WEB / "index.html")


@app.get("/assets/{name}")
def assets(name: str):
    if name not in ("app.js", "style.css"):
        return JSONResponse({"error": "Not found."}, status_code=404)
    return FileResponse(WEB / name)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/api/config")
def config():
    name, model = provider()
    return {"repositories": [{"id": k, **v} for k, v in APPROVED.items()],
            "ai": {"configured": bool(name), "provider": name, "model": model},
            "custom_repositories": True, "threshold": "HIGH", "scan_limit": MAX_SCANS_DAY, "ai_limit": MAX_AI_DAY}


@app.post("/api/scans")
async def start(request: Request):
    try:
        data = await body(request)
    except PublicError as e:
        return JSONResponse({"error": str(e)}, status_code=400)
    status, result = demo.start(data.get("repository"), data.get("repo_url"))
    return JSONResponse(result, status_code=status)


@app.get("/api/scans/{job_id}")
def get(job_id: str):
    status, result = demo.get(job_id)
    return JSONResponse(result, status_code=status)


@app.post("/api/scans/{job_id}/explain")
async def generate(job_id: str, request: Request):
    try:
        data = await body(request)
    except PublicError as e:
        return JSONResponse({"error": str(e)}, status_code=400)
    status, result = await run_in_threadpool(demo.generate, job_id, data.get("finding"))
    return JSONResponse(result, status_code=status)
