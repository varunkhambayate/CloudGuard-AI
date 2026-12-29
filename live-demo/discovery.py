"""Discover a bounded snapshot of public GitHub infrastructure, without cloning code."""
import hashlib
import json
import os
from pathlib import PurePosixPath
import re
import time
import urllib.error
import urllib.parse
import urllib.request

MAX_TREE_BYTES = 2 * 1024 * 1024
MAX_TREE_ITEMS = 8000
MAX_CANDIDATES = 32
MAX_FILES = 12
MAX_FILE_BYTES = 128 * 1024
MAX_TOTAL_BYTES = 512 * 1024
MAX_DISCOVERY_SECONDS = 75
REPO = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9_.-]{1,100}")
URL = re.compile(r"https://github\.com/([A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9_.-]{1,100})/?")
SHA = re.compile(r"[a-f0-9]{40}")
PATH = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*")
EXCLUDED_DIRS = {"vendor", "node_modules", "charts", "templates", "testdata", "__pycache__"}


class PublicError(Exception):
    """Fixed safe messages for the browser."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def read_limited(response, maximum):
    data = response.read(maximum + 1)
    if len(data) > maximum:
        raise PublicError("The upstream response exceeded the demo's size limit.")
    return data


def parse_repo_url(value):
    if not isinstance(value, str) or len(value) > 180:
        raise PublicError("Enter a public GitHub repository URL, such as https://github.com/owner/project.")
    match = URL.fullmatch(value.strip())
    if not match:
        raise PublicError("Only HTTPS github.com/owner/repository URLs are allowed (no branch, query or credentials).")
    repo = match.group(1).removesuffix(".git")
    if not REPO.fullmatch(repo) or repo.split("/")[1] in (".", ".."):
        raise PublicError("Invalid GitHub repository name.")
    return repo


def valid_path(path):
    if not isinstance(path, str) or len(path) > 240 or not PATH.fullmatch(path):
        return False
    parts = path.split("/")
    return len(parts) <= 16 and all(not p.startswith(".") for p in parts) and not any(p.lower() in EXCLUDED_DIRS for p in parts[:-1])


def candidate(path):
    if not valid_path(path):
        return None
    name = PurePosixPath(path).name
    if name == "Dockerfile" or name.startswith("Dockerfile.") or name.endswith(".Dockerfile"):
        return "dockerfile"
    if name.lower().endswith((".yaml", ".yml")):
        return "yaml"
    return None


def github_get(url, maximum, deadline, accept):
    timeout = min(15, deadline - time.monotonic())
    if timeout <= 0:
        raise PublicError("GitHub discovery timed out. Try a smaller repository.")
    # Only constructed GitHub HTTPS endpoints are supported. The optional credential
    # is restricted to public read-only access by the owner and is never sent to raw
    # source URLs, redirects, the scanner, the AI provider, or the browser.
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or parsed.netloc not in ("api.github.com", "raw.githubusercontent.com"):
        raise PublicError("Unexpected GitHub endpoint.")
    headers = {"User-Agent": "CloudGuard-Live-Demo/1.1", "Accept": accept}
    token = os.environ.get("GITHUB_PUBLIC_READ_TOKEN", "").strip()
    if parsed.netloc == "api.github.com" and token:
        if not re.fullmatch(r"github_pat_[A-Za-z0-9_]+", token):
            raise PublicError("GitHub authentication is misconfigured. Use a fine-grained public-read token.")
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.build_opener(NoRedirect()).open(req, timeout=timeout) as response:
            return read_limited(response, maximum)
    except urllib.error.HTTPError as e:
        if e.code == 401:
            raise PublicError("GitHub authentication failed. The demo owner should check the read-only token.") from None
        if e.code == 429 or (e.code == 403 and (e.headers.get("X-RateLimit-Remaining") == "0" or e.headers.get("Retry-After"))):
            raise PublicError("GitHub's request limit was reached. Try later.") from None
        if e.code == 403:
            raise PublicError("GitHub denied access to public source metadata. Try another public repository or ask the demo owner to check configuration.") from None
        if e.code in (301, 302, 307, 308, 404, 409):
            raise PublicError("Repository or commit unavailable. Use a valid, non-empty public GitHub repository.") from None
        raise PublicError("GitHub could not return the requested source.") from None
    except (OSError, ValueError, urllib.error.URLError):
        raise PublicError("GitHub source retrieval failed. Try again later.") from None


def github_json(path, max_bytes, deadline):
    try:
        return json.loads(github_get("https://api.github.com/" + path, max_bytes, deadline, "application/vnd.github+json"))
    except (ValueError, RecursionError):
        raise PublicError("GitHub returned invalid repository metadata.") from None


def is_kubernetes_text(data):
    # A narrow, conservative plain manifest selector; no user-controlled Helm rendering.
    return bool(re.search(rb"(?m)^apiVersion\s*:\s*\S", data) and re.search(rb"(?m)^kind\s*:\s*\S", data))


def discover(repo):
    # Callers pass a canonical string parsed from the URL, never an arbitrary network target.
    if not isinstance(repo, str) or not REPO.fullmatch(repo) or repo.split("/")[1] in (".", ".."):
        raise PublicError("Invalid GitHub repository name.")
    deadline = time.monotonic() + MAX_DISCOVERY_SECONDS
    base = "repos/" + repo
    metadata = github_json(base, 256*1024, deadline)
    if not isinstance(metadata, dict) or metadata.get("private") is not False or metadata.get("visibility") != "public":
        raise PublicError("Only public repositories can be scanned.")
    canonical = metadata.get("full_name")
    if not isinstance(canonical, str) or canonical.lower() != repo.lower() or not REPO.fullmatch(canonical):
        raise PublicError("Repository identity could not be verified.")
    # The GitHub commits endpoint uses the repository's default branch if sha is omitted.
    commits = github_json(base + "/commits?per_page=1", 512*1024, deadline)
    try:
        commit = commits[0]["sha"]
        tree_sha = commits[0]["commit"]["tree"]["sha"]
        if not SHA.fullmatch(commit) or not SHA.fullmatch(tree_sha):
            raise ValueError()
    except (KeyError, IndexError, TypeError, ValueError):
        raise PublicError("Could not pin a default-branch commit.") from None
    snapshot = github_json(base + "/git/trees/" + tree_sha + "?recursive=1", MAX_TREE_BYTES, deadline)
    if (not isinstance(snapshot, dict) or snapshot.get("sha") != tree_sha or snapshot.get("truncated") is not False
            or not isinstance(snapshot.get("tree"), list) or len(snapshot["tree"]) > MAX_TREE_ITEMS):
        raise PublicError("Repository tree is incomplete or too large. Try a smaller repository.")
    choices = []
    skipped_unsupported = 0
    for item in snapshot["tree"]:
        if not isinstance(item, dict):
            raise PublicError("Invalid repository tree entry.")
        path = item.get("path")
        # Never fetch submodules, links, or executable files. Only regular source blobs.
        if item.get("type") != "blob" or item.get("mode") not in ("100644", "100755"):
            continue
        if isinstance(path, str) and path.lower().endswith((".tf", ".tf.json", ".tfvars")):
            skipped_unsupported += 1
        kind = candidate(path)
        if not kind:
            continue
        size, blob = item.get("size"), item.get("sha")
        if type(size) is not int or size < 0 or size > MAX_FILE_BYTES or not isinstance(blob, str) or not SHA.fullmatch(blob):
            raise PublicError("A candidate file exceeds the demo's size limit or lacks verified metadata.")
        choices.append((path, kind, size, blob))
        if len(choices) > MAX_CANDIDATES:
            raise PublicError("Too many potential infrastructure files. Try a smaller repository (32 candidates maximum).")
    if not choices:
        raise PublicError("No supported infrastructure files were discovered. Custom scans support Dockerfiles and plain Kubernetes YAML.")
    if len({c[0] for c in choices}) != len(choices) or sum(c[2] for c in choices) > MAX_TOTAL_BYTES:
        raise PublicError("Candidate files are duplicated or exceed the total 512 KiB limit.")
    files = []
    for path, kind, size, blob in sorted(choices):
        raw_url = "https://raw.githubusercontent.com/" + canonical + "/" + commit + "/" + urllib.parse.quote(path, safe="/")
        data = github_get(raw_url, MAX_FILE_BYTES, deadline, "text/plain")
        # Verify exact Git blob identity in addition to the HTTPS commit-pinned URL.
        if len(data) != size or hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest() != blob:
            raise PublicError("GitHub file contents did not match the pinned tree. No scan was issued.")
        try:
            data.decode("utf-8", errors="strict")
        except UnicodeError:
            raise PublicError("Infrastructure candidate is not UTF-8 text.") from None
        if b"\x00" in data:
            raise PublicError("Infrastructure candidate is not a plain text file.")
        if kind == "yaml" and not is_kubernetes_text(data):
            continue
        if not data.strip():
            raise PublicError("An infrastructure file is empty.")
        files.append((path, data))
        if len(files) > MAX_FILES:
            raise PublicError("Too many supported infrastructure files (12 maximum). Try a smaller repository.")
    if not files:
        raise PublicError("No plain Kubernetes manifests or Dockerfiles found. Terraform, Helm templates and other YAML are not scanned.")
    return {"name": canonical, "repository": canonical, "commit": commit,
            "files": files, "candidate_count": len(choices), "terraform_files_excluded": skipped_unsupported}
