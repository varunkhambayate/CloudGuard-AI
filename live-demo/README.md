# CloudGuard AI — live public demo

This is a **real dynamic web service**, separate from the existing private Kubernetes
dashboard and the static GitHub Pages snapshot. On every accepted scan request the
server downloads the selected source at an immutable Git commit, computes file hashes,
starts a real Trivy 0.77.0 subprocess using the embedded configuration checks, and
normalizes its output with CloudGuard's deterministic security gate. No results are preloaded. The cloud image uses a source rebuild of the Trivy v0.77.0 release with patched Go and module versions (see [container security](../docs/container-security.md)); local installations may use the official pinned version.

Visitors can choose a reviewed snapshot (OpsPilot or CloudGuard AI), or choose
**Custom public GitHub repository** and enter `https://github.com/owner/project`.
Custom mode resolves the latest default-branch commit, checks the public Git tree,
chooses Dockerfiles and plain Kubernetes YAML, and verifies each fetched Git blob.
It does not clone, build, install or execute repository code. The report lists each
scanned file and commit. A PASS applies only to that scope, not the entire repository.

Reports are session-scoped and expire after one hour. No private GitHub credentials,
Docker socket, shell, private repository access, cloud credentials, live cluster access
or uploads are exposed. Image scanning, Terraform and SQLite history remain part of the
private project, not the custom online scanner. Helm templates and arbitrary YAML are
not rendered. Custom scans with incomplete selected-file evidence fail without PASS.

### Upgrade an existing Render deployment

Push the custom repository update to the branch already connected to Render. The
Docker build adds `libseccomp2` and the existing server-side environment variables
remain configured; do not make a new service or token. If automatic deployment does
not start, use the existing service's Manual Deploy → Deploy latest commit. Check
that the service is Live, then select Custom public GitHub repository and try
`https://github.com/docker/getting-started` (not originally on the preset list).

## 1. Hosted backend without additional spending

The prepared `render.yaml` describes **one free Web Service** in Frankfurt, using
the isolated `live-demo/Dockerfile`. Render free services have limited RAM
(512 MB), spin down when idle, can restart, and have usage limits. Do not select
paid plans or attach a payment method if zero cost is required. The demo may
temporarily stop when free allowances are exhausted. No paid database is required.

The scanner's peak child memory was about 160 MiB during the live API validation
on the selected OpsPilot source. This is not a guarantee of a successful Render
deployment; monitor actual hosted memory and logs. A completed scan must come
from Trivy. Errors or timeouts never generate a passing report.

### A. Configure free AI

1. Create/sign in to a free Cloudflare account at https://dash.cloudflare.com/.
2. Go to Workers AI, choose **Use REST API**, then **Create a Workers AI API Token**.
   Use the Workers AI Read/Edit template scoped to your account.
3. Copy the account ID and API token to your own temporary private location.
   Do not share either in chat, in Git, in screenshots or in the browser frontend.
4. Remain on Workers Free. The public service uses the documented
   `@cf/meta/llama-3.1-8b-instruct` REST endpoint within the free AI allowance.
   Free-plan exhaustion produces an error; no alternative paid provider is used.

### B. Deploy Render

1. Sign in at https://dashboard.render.com/ using GitHub.
2. Select **New → Blueprint** and connect the CloudGuard-AI repository.
3. Choose the branch containing this change (feature/live-online-demo until it
   is merged into main). Render reads `render.yaml` from that branch.
4. Verify the plan is **Free** and the only resource is the public demo web service.
5. Enter the two requested secret environment variables: `CF_ACCOUNT_ID` and
   `CF_AI_TOKEN`. They are stored server-side. Do not commit them.
6. Apply/deploy and wait for the Docker build. Render supplies a public HTTPS
   `onrender.com` URL; open that exact URL, select OpsPilot, and run a scan.
7. Click a finding and **Request AI explanation**. Verify that the scanner fix
   remains separate and the gate is BLOCK for the two known HIGH findings.
   Select CloudGuard AI for the known passing configuration snapshot.
8. Check the custom URL option with a small external public repository.

Alternatively create a new **Web Service** manually: repository CloudGuard-AI,
branch feature/live-online-demo (or main after merge), runtime Docker, instance
Free, region Frankfurt, root directory blank, Dockerfile path
`./live-demo/Dockerfile`, Docker build context `.`, health check `/health`,
and both secret environment variables. Leave the start command at the Docker
default. Render binds its supplied PORT (default 10000).

### Optional: authenticate public GitHub metadata requests

Anonymous REST API traffic is limited by the outbound IP address. If hosted custom
scans hit that limit, create a fine-grained GitHub PAT with **Public repositories
(read-only)** access, your own account as resource owner, a short expiration, and
no additional permissions. Set `GITHUB_PUBLIC_READ_TOKEN` in the existing Render
service's Environment settings. Never use your personal CLI login token, a token
with private-repository access, or a token with write permissions. The server
attaches this optional credential only to `api.github.com` HTTPS metadata requests;
raw source file downloads remain anonymous. No redirects are followed and the
public-repository check is still mandatory. The token must not be in Git or a
client-side variable. Redeploy after setting it and rotate it before expiration.
Additional upstream abuse restrictions can still apply.

## 2. Run locally on the Mac (no cloud AI token needed)

From the repository root with Python 3.12, Trivy **0.77.0** and Ollama installed:

```bash
ollama list
python3.12 -m venv .venv-live
source .venv-live/bin/activate
pip install -r requirements.txt
python live-demo/run_local.py
```

Open http://127.0.0.1:8091. Locally it uses the existing qwen2.5:0.5b Ollama model.
Custom scans on Linux require libseccomp; on macOS they require sandbox-exec. If the
network restriction cannot be enabled the custom scan fails closed. The local demo
deliberately binds only to localhost. Do not expose the original
private dashboard or Mac credentials to the internet.

## 3. Security and cost boundaries

- Strict HTTPS github.com/owner/repository URLs only; server constructs all API
  and raw URLs using fixed GitHub hosts. No redirects, branches, query strings,
  credentials, uploads, private repositories or submodules. No user-defined scan
  commands, model or check configuration.
- Custom scope: at most 8,000 tree entries, 2 MiB metadata tree, 32 candidate
  files, 12 supported files, 128 KiB per file, 512 KiB combined candidates,
  75-second discovery budget, bounded Trivy execution. Non-plain YAML, hidden,
  vendor and Helm template paths are excluded. Larger repositories may be rejected.
- Read-only HTTPS fetch of small text files, verified against Git blob identity.
  No archived source is extracted and no credentials are inherited by Trivy.
  Custom Trivy runs disable network syscalls on Linux with seccomp, or use macOS
  sandbox-exec to deny networking. This is a network restriction, not complete
  hostile-code isolation; Terraform remote modules and Helm rendering are not enabled.
  The unauthenticated GitHub API also imposes upstream rate limits.
- One active scan/AI operation, 15-second scan cooldown, 16 scan starts and 24
  AI calls per rolling 24-hour process lifetime, maximum 3 explanations per
  report, bounded request/report/source sizes and subprocess timeouts.
- Process quotas reset on host restart; free-provider account quotas are the
  ultimate limits. Session results are in memory, not persisted on the public service.
- AI receives only public scanner finding fields. It is advisory and is requested
  to explain risks, not to propose a fix. It cannot change scanner remediation,
  source evidence, or gate. Small or larger models can still hallucinate.
- No current production-safety claim. Review the final container vulnerabilities,
  resource usage, host limits and abuse controls before using it beyond a bounded
  portfolio demonstration. Keep the private Kubernetes version and the static
  GitHub Pages snapshot as independent alternatives.

## 4. Verification

Actual local API execution downloaded the approved OpsPilot commit
b7c407dc86e9dc8686f15a47f27f4ae54f8a4956 and executed Trivy, producing 288
check records, two HIGH KSV-0014 findings and BLOCK. The CloudGuard commit
ac95d7395d7b021b627afd1e37a0066692e48e9c produced 126 records and PASS.
The upgraded custom URL path independently discovered and scanned both of those
repositories with the same results. On `docker/getting-started` (not in the preset
list), Trivy scanned the Dockerfile at commit
2fc666a7bcdcf7b80624926413bdc2013849e728: 27 check records, 3 findings, BLOCK.
Thirty automated checks passed, including URL restrictions, verified blob hashes,
truncated tree/size rejection and a network sandbox probe. The public custom mode
is not a whole-repository security audit or production authorization system.
Invalid URLs and cross-origin mutations were rejected. A request
for AI with no installed provider credentials returned an explicit unavailable
error, not a simulated answer. The upgraded hosted Docker build, Render deployment and cloud model inference still
need verification on the deployed service.
