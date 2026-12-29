# CloudGuard AI — live public demo

This is a **real dynamic web service**, separate from the existing private Kubernetes
dashboard and the static GitHub Pages snapshot. On every accepted scan request the
server downloads the selected approved repository's reviewed Dockerfile/Kubernetes
YAML files at an immutable Git commit, computes file hashes, starts a real Trivy
0.77.0 subprocess using the embedded configuration checks, and normalizes its output
with CloudGuard's existing deterministic security gate. No results are preloaded.

Visitors choose OpsPilot or CloudGuard AI, run a live scan, inspect source commit,
file hashes, policy result, finding locations and authoritative scanner remediation,
then optionally request a model-generated explanation of a finding. Reports are
session-scoped and expire after one hour. No passwords, arbitrary inputs, Docker
socket, shell, private repository access, cloud credentials, live cluster access or
uploads are exposed. This public service scans configuration files only; image
scanning and the persistent SQLite dashboard remain in the full private project.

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

Alternatively create a new **Web Service** manually: repository CloudGuard-AI,
branch feature/live-online-demo (or main after merge), runtime Docker, instance
Free, region Frankfurt, root directory blank, Dockerfile path
`./live-demo/Dockerfile`, Docker build context `.`, health check `/health`,
and both secret environment variables. Leave the start command at the Docker
default. Render binds its supplied PORT (default 10000).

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
The local demo deliberately binds only to localhost. Do not expose the original
private dashboard or Mac credentials to the internet.

## 3. Security and cost boundaries

- Repository names, immutable revisions and exact file paths are selected on
  the server; request data cannot select a URL, shell command or model.
- Read-only HTTPS fetch of small text files; no repository code is executed.
  No archived source is extracted, and no credentials are inherited by Trivy.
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
Unapproved URL requests and cross-origin mutations were rejected. A request
for AI with no installed provider credentials returned an explicit unavailable
error, not a simulated answer. Hosted Docker build, Render deployment and real
Cloudflare inference require owner configuration and verification.
