"""Normalize Trivy output and enforce a deterministic security policy."""
import datetime as dt
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import uuid

SEVERITIES = ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL")
MAX_REPORT = 16 * 1024 * 1024
MAX_FINDINGS = 20000


class ScanError(Exception):
    pass


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def field(value, limit=2000):
    return "".join(c for c in value[:limit] if c.isprintable() or c in "\n\t") if isinstance(value, str) else ""


def integer(value):
    return value if type(value) is int and value >= 0 else 0


def git_metadata(path):
    def git(*args):
        try:
            return subprocess.check_output(
                ["git", "-C", str(path), *args], stderr=subprocess.DEVNULL,
                timeout=15, text=True,
            ).strip()
        except (OSError, subprocess.SubprocessError):
            return None
    commit = git("rev-parse", "HEAD")
    dirty = git("status", "--porcelain", "--untracked-files=normal") if commit else None
    return {"commit": commit, "dirty": None if dirty is None else bool(dirty)}


def gate(findings, threshold, coverage, exceptions=0):
    if not coverage or exceptions:
        return "INCONCLUSIVE"
    if any(f["severity"] == "UNKNOWN" or SEVERITIES.index(f["severity"]) >= SEVERITIES.index(threshold)
           for f in findings):
        return "BLOCK"
    return "PASS"


def normalize(raw, mode, target, version, threshold, metadata=None, duration=0):
    if not isinstance(raw, dict) or raw.get("SchemaVersion") != 2:
        raise ScanError("Expected Trivy JSON schema version 2.")
    results = raw.get("Results")
    if results is None:
        results = []
    if not isinstance(results, list):
        raise ScanError("Invalid Trivy Results.")
    findings = []
    coverage = exceptions = 0
    for result in results:
        if not isinstance(result, dict):
            raise ScanError("Invalid Trivy result.")
        path = field(result.get("Target"), 500)
        entries = result.get("Misconfigurations" if mode == "config" else "Vulnerabilities") or []
        if not isinstance(entries, list):
            raise ScanError("Invalid findings array.")
        if mode == "image":
            # A clean report still needs evidence of package inventory.
            packages = result.get("Packages") or []
            if not isinstance(packages, list):
                raise ScanError("Invalid package inventory.")
            coverage += len(packages)
        for item in entries:
            if not isinstance(item, dict):
                raise ScanError("Invalid finding.")
            if mode == "config":
                status = item.get("Status")
                if status == "PASS":
                    coverage += 1
                    continue
                if status == "EXCEPTION":
                    exceptions += 1
                    continue
                if status != "FAIL":
                    raise ScanError("Unexpected configuration check status: scan cannot be trusted.")
                coverage += 1
            severity = field(item.get("Severity")).upper()
            severity = severity if severity in SEVERITIES else "UNKNOWN"
            identifier = field(item.get("ID" if mode == "config" else "VulnerabilityID"), 120)
            if not identifier:
                raise ScanError("Finding missing scanner identifier.")
            cause = item.get("CauseMetadata") or {}
            if not isinstance(cause, dict):
                cause = {}
            findings.append({
                "id": identifier,
                "severity": severity,
                "type": field(result.get("Type"), 80),
                "target": path,
                "title": field(item.get("Title")),
                "description": field(item.get("Description")),
                "resolution": field(item.get("Resolution")) if mode == "config" else "",
                "package": field(item.get("PkgName"), 300),
                "installed": field(item.get("InstalledVersion"), 150),
                "fixed": field(item.get("FixedVersion"), 300),
                "line": integer(cause.get("StartLine")),
                "reference": field(item.get("PrimaryURL"), 500),
            })
            if len(findings) > MAX_FINDINGS:
                raise ScanError("Too many findings: narrow the scan scope; report not silently truncated.")
    findings.sort(key=lambda f: (-SEVERITIES.index(f["severity"]), f["id"], f["target"], f["line"], f["package"]))
    # Retain exact image identity when present; no credentials or arbitrary raw report fields.
    image_meta = raw.get("Metadata") if mode == "image" else {}
    image_meta = image_meta if isinstance(image_meta, dict) else {}
    digests = image_meta.get("RepoDigests") or []
    digests = [field(d, 500) for d in digests if isinstance(d, str)][:20] if isinstance(digests, list) else []
    report = {
        "schema": 1, "id": str(uuid.uuid4()), "created_at": now(),
        "target": field(target, 500), "mode": mode, "scanner": field(version, 200),
        "duration_seconds": round(duration, 2), "git": metadata or {"commit": None, "dirty": None},
        "image_id": field(image_meta.get("ImageID"), 150), "image_digests": digests,
        "coverage": coverage, "exceptions": exceptions, "threshold": threshold,
        "decision": gate(findings, threshold, coverage, exceptions),
        "findings": findings, "explanations": {},
    }
    return validate(report)


def validate(report):
    """Treat imported reports as untrusted data; recompute their decision."""
    if not isinstance(report, dict) or type(report.get("schema")) is not int or report["schema"] != 1:
        raise ScanError("Unsupported CloudGuard report schema.")
    allowed = {"schema", "id", "created_at", "target", "mode", "scanner", "duration_seconds",
               "git", "image_id", "image_digests", "coverage", "exceptions", "threshold",
               "decision", "findings", "explanations"}
    if set(report) != allowed:
        raise ScanError("Invalid report fields.")
    try:
        if str(uuid.UUID(report["id"])) != report["id"]:
            raise ValueError()
        if dt.datetime.fromisoformat(report["created_at"]).tzinfo is None:
            raise ValueError()
    except (TypeError, ValueError, AttributeError):
        raise ScanError("Invalid report identity or timestamp.") from None
    if report["mode"] not in ("config", "image") or report["threshold"] not in SEVERITIES[1:]:
        raise ScanError("Invalid scan mode or policy threshold.")
    for key, limit in (("target",500),("scanner",200),("image_id",150),("created_at",64)):
        if not isinstance(report[key],str) or len(report[key]) > limit:
            raise ScanError("Invalid report text.")
    if not report["target"] or not report["scanner"]:
        raise ScanError("Missing target or scanner version.")
    for key in ("coverage","exceptions"):
        if type(report[key]) is not int or not 0 <= report[key] <= 100000000:
            raise ScanError("Invalid scan coverage.")
    duration = report["duration_seconds"]
    if type(duration) not in (int,float) or not 0 <= duration <= 86400:
        raise ScanError("Invalid scan duration.")
    meta = report["git"]
    if not isinstance(meta,dict) or set(meta) != {"commit","dirty"}:
        raise ScanError("Invalid Git metadata.")
    if meta["commit"] is not None and (not isinstance(meta["commit"],str) or not re.fullmatch(r"[a-f0-9]{40,64}", meta["commit"])):
        raise ScanError("Invalid Git commit.")
    if meta["dirty"] is not None and type(meta["dirty"]) is not bool:
        raise ScanError("Invalid Git dirty flag.")
    digests = report["image_digests"]
    if not isinstance(digests,list) or len(digests)>20 or any(not isinstance(d,str) or len(d)>500 for d in digests):
        raise ScanError("Invalid image digests.")
    findings = report["findings"]
    if not isinstance(findings,list) or len(findings)>MAX_FINDINGS:
        raise ScanError("Invalid findings array.")
    text_fields = {"id":120,"severity":10,"type":80,"target":500,"title":2000,"description":2000,
                   "resolution":2000,"package":300,"installed":150,"fixed":300,"reference":500}
    for f in findings:
        if not isinstance(f,dict) or set(f) != set(text_fields)|{"line"}:
            raise ScanError("Invalid finding fields.")
        if any(not isinstance(f[k],str) or len(f[k])>v for k,v in text_fields.items()):
            raise ScanError("Invalid finding text.")
        if not f["id"] or f["severity"] not in SEVERITIES or type(f["line"]) is not int or f["line"]<0:
            raise ScanError("Invalid finding identity or severity.")
    if report["mode"] == "config" and report["coverage"] < len(findings):
        raise ScanError("Invalid configuration coverage.")
    explanations = report["explanations"]
    if not isinstance(explanations,dict) or len(explanations)>len(findings):
        raise ScanError("Invalid explanation map.")
    for index, value in explanations.items():
        if not isinstance(index,str) or not index.isdecimal() or len(index)>5 or not 0<=int(index)<len(findings) or str(int(index))!=index:
            raise ScanError("Invalid explanation index.")
        if not isinstance(value,dict) or set(value)!={"model","text"} or any(not isinstance(value[k],str) for k in value) or len(value["model"])>120 or len(value["text"])>6000:
            raise ScanError("Invalid explanation.")
    if report["decision"] != gate(findings, report["threshold"], report["coverage"], report["exceptions"]):
        raise ScanError("Reported gate does not match calculated policy.")
    if len(json.dumps(report,ensure_ascii=False,allow_nan=False).encode())>MAX_REPORT:
        raise ScanError("Report exceeds 16 MiB.")
    return report


def load_report(path):
    if Path(path).stat().st_size > MAX_REPORT:
        raise ScanError("Report exceeds 16 MiB.")
    return validate(json.loads(Path(path).read_text(encoding="utf-8")))


def save_report(report, path):
    validate(report)
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".cloudguard-", dir=path.parent)
    try:
        with os.fdopen(fd,"w",encoding="utf-8") as f:
            json.dump(report,f,ensure_ascii=False,allow_nan=False,separators=(",",":"))
            f.write("\n")
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def scan(mode, target, threshold="HIGH", timeout=600, project=None, image_source="auto"):
    import time
    binary = shutil.which("trivy")
    if not binary:
        raise ScanError("Trivy not installed. On macOS: brew install trivy")
    if mode == "config":
        target_path = Path(target).expanduser().resolve()
        if not target_path.is_dir():
            raise ScanError("Configuration target must be an existing directory.")
        name = project or target_path.name
        metadata = git_metadata(target_path)
        target = str(target_path)
    else:
        if not target or target.startswith("-") or any(c.isspace() for c in target):
            raise ScanError("Use a valid container image reference.")
        name = project or target
        metadata = None
    # Keep scanner working directory and report private; do not load target's trivy.yaml or ignore file.
    env = {k:v for k,v in os.environ.items() if not k.startswith("TRIVY_")}
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="cloudguard-") as directory:
        work = Path(directory)
        (work/"empty.yaml").write_text("{}\n")
        (work/"empty.ignore").touch()
        output = work/"result.json"
        try:
            version = subprocess.check_output([binary,"--version"],cwd=work,env=env,text=True,timeout=20).splitlines()[0]
            args = [binary,mode,"--config",str(work/"empty.yaml"),"--ignorefile",str(work/"empty.ignore"),
                    "--format","json","--output",str(output),"--exit-code","0","--timeout",f"{timeout}s","--disable-telemetry","--skip-version-check"]
            if mode == "config":
                args += ["--include-non-failures","--skip-dirs",".git,.terraform,node_modules,.venv"]
            else:
                args += ["--scanners","vuln","--list-all-pkgs","--no-progress"]
                if image_source != "auto":
                    args += ["--image-src",image_source]
            args += ["--",target]
            result = subprocess.run(args,cwd=work,env=env,timeout=timeout+30,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        except subprocess.TimeoutExpired:
            raise ScanError("Trivy timed out; no passing report generated.") from None
        if result.returncode != 0:
            # Raw scanner errors may include source text, registry credentials or paths.
            raise ScanError(f"Trivy exited with code {result.returncode}; run Trivy directly to troubleshoot. No passing report generated.")
        if re.search(rb"\t(?:ERROR|FATAL)\t",result.stderr):
            raise ScanError("Trivy reported an error; no passing report generated.")
        if not output.is_file() or output.stat().st_size > 128*1024*1024:
            raise ScanError("Scanner report missing or too large; no passing report generated.")
        try:
            raw = json.loads(output.read_text(encoding="utf-8"))
        except (ValueError,OSError) as exc:
            raise ScanError("Unreadable Trivy report.") from exc
        return normalize(raw,mode,name,version,threshold,metadata,time.monotonic()-started)
