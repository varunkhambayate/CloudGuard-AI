"""Private, read-only-to-infrastructure dashboard for normalized scan reports."""
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import sqlite3

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from .core import MAX_REPORT, ScanError, validate

WEB = Path(__file__).parent / "web"


def create_app(db_path=None, token=None):
    if token is None:
        token = Path(os.environ.get("CLOUDGUARD_TOKEN_FILE","/auth/token" if Path("/auth/token").is_file() else ".cloudguard/token")).read_text().strip()
    if len(token)<32:
        raise RuntimeError("Dashboard token must be at least 32 characters.")
    db_path = Path(db_path or os.environ.get("CLOUDGUARD_DB",".cloudguard/reports.sqlite3"))
    db_path.parent.mkdir(parents=True,exist_ok=True)
    # Restrict new files on the local workstation. Kubernetes volume permissions also apply.
    os.umask(0o077)
    def connect():
        return sqlite3.connect(db_path,timeout=10)
    with connect() as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("""CREATE TABLE IF NOT EXISTS reports (
                   id TEXT PRIMARY KEY, created_at TEXT NOT NULL, target TEXT NOT NULL,
                   mode TEXT NOT NULL, decision TEXT NOT NULL, count INTEGER NOT NULL,
                   body TEXT NOT NULL, evidence_hash TEXT NOT NULL)""")
    app = FastAPI(title="CloudGuard AI",docs_url=None,redoc_url=None,openapi_url=None)
    credentials = f"cloudguard:{token}".encode()

    @app.middleware("http")
    async def protect(request: Request, call_next):
        if request.url.path != "/health":
            host = request.headers.get("host","")
            if host.split(":")[0] not in ("localhost","127.0.0.1"):
                return JSONResponse({"error":"Use the loopback dashboard URL."},status_code=403)
            origin = request.headers.get("origin")
            if request.method not in ("GET","HEAD") and (origin and origin != "http://"+host or request.headers.get("sec-fetch-site")=="cross-site"):
                return JSONResponse({"error":"Cross-origin request rejected."},status_code=403)
            try:
                scheme, encoded = request.headers.get("authorization","").split(" ",1)
                authenticated = scheme.lower()=="basic" and hmac.compare_digest(base64.b64decode(encoded,validate=True),credentials)
            except (ValueError,TypeError):
                authenticated = False
            if not authenticated:
                return JSONResponse({"error":"Authentication required."},status_code=401,
                                    headers={"WWW-Authenticate":'Basic realm="CloudGuard AI", charset="UTF-8"'})
        response = await call_next(request)
        response.headers["Cache-Control"]="no-store"
        response.headers["X-Content-Type-Options"]="nosniff"
        response.headers["X-Frame-Options"]="DENY"
        response.headers["Referrer-Policy"]="no-referrer"
        response.headers["Content-Security-Policy"]="default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        return response

    @app.get("/health")
    def health():
        try:
            with connect() as db:
                db.execute("SELECT id FROM reports LIMIT 1").fetchone()
        except sqlite3.Error:
            return JSONResponse({"status":"unavailable"},status_code=503)
        return {"status":"ok"}

    @app.get("/")
    def index():
        return FileResponse(WEB/"index.html")

    @app.get("/assets/{name}")
    def asset(name: str):
        if name not in ("app.js","style.css"):
            return JSONResponse({"error":"Not found."},status_code=404)
        return FileResponse(WEB/name)

    @app.get("/api/reports")
    def list_reports():
        with connect() as db:
            rows = db.execute("SELECT id,created_at,target,mode,decision,count FROM reports ORDER BY created_at DESC LIMIT 100").fetchall()
        return [dict(zip(("id","created_at","target","mode","decision","count"),row)) for row in rows]

    @app.get("/api/reports/{report_id}")
    def get_report(report_id: str):
        with connect() as db:
            row = db.execute("SELECT body FROM reports WHERE id=?",(report_id,)).fetchone()
        if row is None:
            return JSONResponse({"error":"Report not found."},status_code=404)
        return JSONResponse(json.loads(row[0]))

    @app.post("/api/reports")
    async def import_report(request: Request):
        if request.headers.get("content-type","").split(";")[0]!="application/json":
            return JSONResponse({"error":"JSON required."},status_code=415)
        data = bytearray()
        async for chunk in request.stream():
            if len(data)+len(chunk)>MAX_REPORT:
                return JSONResponse({"error":"Report too large (16 MiB maximum)."},status_code=413)
            data.extend(chunk)
        try:
            report=validate(json.loads(data))
        except (ScanError,ValueError,TypeError,KeyError,RecursionError):
            return JSONResponse({"error":"Invalid or inconsistent CloudGuard report."},status_code=422)
        immutable={k:v for k,v in report.items() if k!="explanations"}
        digest=hashlib.sha256(json.dumps(immutable,sort_keys=True,ensure_ascii=False,separators=(",",":")).encode()).hexdigest()
        body=json.dumps(report,ensure_ascii=False,separators=(",",":"))
        with connect() as db:
            db.execute("BEGIN IMMEDIATE")
            existing=db.execute("SELECT evidence_hash FROM reports WHERE id=?",(report["id"],)).fetchone()
            if existing and existing[0]!=digest:
                return JSONResponse({"error":"A report with this ID has different scan evidence."},status_code=409)
            db.execute("""INSERT INTO reports VALUES (?,?,?,?,?,?,?,?)
                          ON CONFLICT(id) DO UPDATE SET body=excluded.body""",
                       (report["id"],report["created_at"],report["target"],report["mode"],report["decision"],len(report["findings"]),body,digest))
        return {"id":report["id"],"decision":report["decision"]}

    return app
