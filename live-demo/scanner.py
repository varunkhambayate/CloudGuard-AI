"""Fresh Trivy runs from immutable public GitHub source snapshots."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

from cloudguard.core import normalize, ScanError
from .discovery import PublicError, NoRedirect, read_limited, discover

# Deliberately immutable and limited to the public IaC files reviewed at these commits.
# Custom mode is handled separately by discovery.py.
APPROVED = {
    "opspilot": {
        "name": "OpsPilot", "repository": "varunkhambayate/OpsPilot",
        "commit": "b7c407dc86e9dc8686f15a47f27f4ae54f8a4956",
        "files": ["Dockerfile", "k8s/namespace.yaml", "k8s/demo.yaml", "k8s/monitor.yaml"],
        "description": "Kubernetes monitoring and incident management",
    },
    "cloudguard": {
        "name": "CloudGuard AI", "repository": "varunkhambayate/CloudGuard-AI",
        "commit": "ac95d7395d7b021b627afd1e37a0066692e48e9c",
        "files": ["Dockerfile", "k8s/cloudguard.yaml"],
        "description": "DevSecOps infrastructure security platform",
    },
}
TRIVY_VERSION = "0.77.0"
MAX_FILE = 256 * 1024
MAX_RAW = 8 * 1024 * 1024
MAX_PUBLIC_REPORT = 1024 * 1024


def fetch_file(repo, commit, file):
    # All three strings originate from APPROVED, not from a visitor.
    url = f"https://raw.githubusercontent.com/{repo}/{commit}/{file}"
    req = urllib.request.Request(url, headers={"User-Agent": "CloudGuard-Live-Demo/1.0"})
    try:
        with urllib.request.build_opener(NoRedirect()).open(req, timeout=20) as res:
            content = read_limited(res, MAX_FILE)
        if not content or b"\x00" in content:
            raise PublicError("An approved source file is empty or not a text file.")
        content.decode("utf-8", errors="strict")
        return content
    except (OSError, UnicodeError, urllib.error.URLError) as exc:
        raise PublicError("Could not retrieve an approved public source file from GitHub. Try again later.") from exc


def run_scan(repo_id, custom_repo=None):
    if custom_repo is None and repo_id not in APPROVED:
        raise PublicError("Repository is not approved.")
    started = time.monotonic()
    meta = discover(custom_repo) if custom_repo is not None else APPROVED[repo_id]
    binary = shutil.which("trivy")
    if not binary:
        raise PublicError("The Trivy scanner is not installed on the demo server.")
    try:
        with tempfile.TemporaryDirectory(prefix="cloudguard-public-") as dirname:
            work = Path(dirname)
            source = work / "source"
            source.mkdir()
            evidence = []
            sources = meta["files"] if custom_repo is not None else (
                (file, fetch_file(meta["repository"], meta["commit"], file)) for file in meta["files"])
            for file, content in sources:
                dest = source / file
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(content)
                evidence.append({"path": file, "sha256": hashlib.sha256(content).hexdigest(),
                                 "bytes": len(content)})
            (work / "config.yaml").write_text("{}\n")
            (work / "ignore").touch()
            output = work / "report.json"
            # Child gets only the minimum environment. In particular it never
            # inherits the hosting provider's AI API token or other secrets.
            env = {"PATH": os.defpath, "HOME": str(work), "TMPDIR": str(work),
                   "GOMAXPROCS": "1", "GOMEMLIMIT": "200MiB", "GOGC": "30",
                   "LANG": "C.UTF-8"}
            # For custom sources, network isolation is mandatory for *both* scanner invocations.
            launcher = [sys.executable, str(Path(__file__).with_name("sandbox.py"))] if custom_repo is not None else []
            version = subprocess.check_output(launcher + [binary, "--version"], env=env, cwd=work,
                                              timeout=15, text=True).splitlines()[0]
            args = launcher + [binary, "config", "--config", str(work/"config.yaml"),
                    "--ignorefile", str(work/"ignore"), "--cache-dir", str(work/"cache"),
                    "--include-non-failures", "--skip-check-update", "--format", "json",
                    "--output", str(output), "--exit-code", "0", "--timeout", "90s",
                    "--disable-telemetry", "--skip-version-check", "--misconfig-scanners", "dockerfile,kubernetes", "--", str(source)]
            if version.strip() != f"Version: {TRIVY_VERSION}":
                raise PublicError("This demo requires its pinned Trivy version.")
            stderr_path = work / "scanner.log"
            with stderr_path.open("wb") as log:
                p = subprocess.run(args, cwd=work, env=env, timeout=105,
                                   stdout=subprocess.DEVNULL, stderr=log)
            if stderr_path.stat().st_size > 512*1024:
                raise PublicError("Scanner logs exceeded the demo's size limit.")
            if p.returncode:
                raise PublicError("Trivy could not complete the scan. No passing gate was issued.")
            # With an intentionally empty cache and --skip-check-update, Trivy
            # v0.77.0 logs the known embedded-check fallback at ERROR level.
            # No other scanner ERROR/FATAL messages are accepted.
            for line in stderr_path.read_text(encoding="utf-8", errors="replace").splitlines():
                if re.search(r"\t(?:ERROR|FATAL)\t", line):
                    if ("\tERROR\t[misconfig] Falling back to embedded checks" in line
                            and "cache does not exist" in line):
                        continue
                    raise PublicError("Trivy reported a scan error. No passing gate was issued.")
            if not output.is_file() or output.stat().st_size > MAX_RAW:
                raise PublicError("The scanner did not produce a bounded report.")
            raw = json.loads(output.read_text(encoding="utf-8"))
            if custom_repo is not None:
                # A partially parsed custom snapshot must not get a misleading passing gate.
                results = raw.get("Results") or []
                observed = {r.get("Target") for r in results if isinstance(r, dict) and r.get("Misconfigurations")}
                missing = [e["path"] for e in evidence if e["path"] not in observed]
                if missing:
                    raise PublicError("Trivy did not return configuration checks for every selected file. No passing gate was issued.")
            report = normalize(raw, "config", meta["name"], version, "HIGH",
                               {"commit": meta["commit"], "dirty": False},
                               time.monotonic() - started)
            if len(json.dumps(report).encode()) > MAX_PUBLIC_REPORT:
                raise PublicError("The scan exceeded the public report size limit.")
            return {"report": report, "source": {"repository": meta["repository"],
                    "commit": meta["commit"], "files": evidence,
                    "check_bundle": "Trivy 0.77.0 embedded configuration checks · " + os.environ.get("CLOUDGUARD_TRIVY_BUILD", "Pinned local scanner"),
                    "scope": ("Discovered Dockerfiles and plain Kubernetes YAML only; pinned default-branch commit; no Terraform, Helm, image or dependency scan" if custom_repo is not None else "Approved Dockerfile and Kubernetes YAML only; no live cluster or image scan"),
                    "candidate_count": meta.get("candidate_count", len(evidence)),
                    "terraform_files_excluded": meta.get("terraform_files_excluded", 0)}}
    except PublicError:
        raise
    except subprocess.TimeoutExpired as exc:
        raise PublicError("The scan timed out on the demo server. No passing gate was issued.") from exc
    except subprocess.CalledProcessError as exc:
        raise PublicError("Scanner startup or network isolation failed. No passing gate was issued.") from exc
    except (OSError, ValueError, ScanError) as exc:
        raise PublicError("The scanner returned incomplete or invalid evidence. Try again later.") from exc
