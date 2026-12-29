# CloudGuard AI
**Local-first DevSecOps scanner and report dashboard.** Scan actual infrastructure
repositories and built container images before release. CloudGuard runs Trivy;
it does not implement a replacement security scanner or fabricate scan results.

## Live public demo (dynamic backend)

**[Open the live CloudGuard AI scanner](https://cloudguard-live-demo.onrender.com)**

Choose one of the reviewed repository snapshots or enter a small public GitHub URL,
run actual Trivy Dockerfile/Kubernetes configuration checks, inspect the pinned commit
and security decision, and request a Cloudflare Workers AI explanation. The public
service is rate limited, can cold-start on the free hosting plan, and is not an
unrestricted repository or production compliance scanner. The complete private CLI
also supports local image scans and additional IaC types.

The separate [live demo service](live-demo/README.md) runs genuine Trivy scans
on approved repository snapshots or small custom public GitHub repositories,
resolving their latest default-branch commit and discovering Dockerfiles and plain
Kubernetes manifests. It also supports on-demand model explanations. It is designed to deploy as a free Render web service using
the included `render.yaml` (auto-deploy after CI checks pass) and Cloudflare Workers AI's free allowance; no personal
Mac, private Kubernetes workspace or database is exposed to visitors. See the
deployment instructions to configure the two server-side AI settings. The
original GitHub Pages report viewer remains a read-only historical preview.

## Public project preview

The repository includes an interactive read-only dashboard in
[`docs/index.html`](docs/index.html), built from the same frontend and three
reviewed, actual Trivy scan snapshots collected on 28 December 2026.
It is not a live scanner or a publicly exposed Kubernetes backend.
On macOS, preview it offline with `open docs/index.html`. Once GitHub Pages
is configured (see section 7), visitors can browse it from the public URL.

## What it does
- Scans Terraform, Kubernetes YAML, Dockerfiles and other Trivy-supported configuration files.
- Inventories container packages and reports vulnerabilities from Trivy's vulnerability database.
- Generates normalized JSON evidence, source locations, Git commit/working-tree metadata, image ID/digests, severity counts and an independent threshold gate.
- Stores scan history in SQLite with a browser-based report import, filters, finding details, and remediation guidance.
- Optionally sends a limited finding record to **local Ollama** for advisory explanation. It never lets AI determine the security gate or execute a command.
- Supplies a Docker image, restricted Kubernetes manifests, a persistent volume, a kind deployment launcher, and GitHub Actions quality, security and Kubernetes jobs.

## Architecture
```
Developer/CI runner -- real code or image --> Trivy --> CloudGuard CLI
                                                       |
                                  deterministic gate + JSON report
                                                       |
                          local Ollama (optional) <-- finding metadata
                                                       |
                  authenticated import --> FastAPI dashboard --> SQLite/PVC
```
The scanner and dashboard are deliberately separate. The dashboard cannot read
the developer's repositories, Docker socket, Kubernetes credentials or cloud account.
The CLI has no web server and does not apply Terraform or Kubernetes changes.

## 1. Start on macOS (local)

Requirements: Python 3.12, Git, Trivy; Docker Desktop/kind/kubectl only for the
Kubernetes option; Ollama only for AI. No paid cloud or API is required.
Public GitHub Actions can be used within the applicable free usage terms;
check your account limits before using private runners.

From the extracted CloudGuard-AI directory:
```bash
brew install python@3.12 trivy
trivy --version
python3.12 --version
chmod +x start.sh scripts/*.sh
./start.sh
```
The launcher creates a virtual environment and installs pinned dependencies.
Open http://127.0.0.1:8090. The browser asks for HTTP Basic credentials:
username **cloudguard**; password is this machine's randomly generated token.

In another terminal in CloudGuard-AI:
```bash
cat .cloudguard/token
```
Do not send or commit that token. Ctrl+C stops the foreground server; reports and
token remain on disk. The browser may cache Basic credentials until closed.

## 2. Scan a real project

The following example scans your existing OpsPilot checkout, not a demo repository.
Run in the CloudGuard-AI directory in a separate terminal:
```bash
python3.12 -m cloudguard config ~/Documents/OpsPilot -o reports/opspilot.json
```
If you get `BLOCK`, the scan worked and identified at least one finding meeting
the policy threshold. The report still exists. Visit the dashboard, click
**Import scan report**, and select `reports/opspilot.json`.
For any other repository, replace the path with its checkout directory.
Configuration scans do not require Docker, a Kubernetes cluster, AWS or Terraform credentials.
CloudGuard evaluates static files, not live deployed resources, and may not see
computed values or unrendered templates. Inspect rendered manifests or Terraform
plan material only when authorized; never commit sensitive plan files.

To scan an actual locally built image, with Docker running:
```bash
docker images
python3.12 -m cloudguard image opspilot:0.2.0 --image-source docker -o reports/opspilot-image.json
```
Use a tag present in your local Docker image inventory. Other image sources:
```bash
python3.12 -m cloudguard image python:3.12-slim --image-source remote -o reports/python-base.json
```
Registry image scans may download layers and vulnerability databases. Trivy uses
its normal registry authentication configuration; CloudGuard strips TRIVY_*
environment overrides to prevent bypassing scan policy. For private images use
the appropriate authorized Docker credential helper. No credentials are stored
in reports. The first scan can take several minutes.

### Gate contract
| Exit code | Meaning |
|---|---|
| 0 | PASS: completed covered scan with no findings at/above threshold and no unknown severity |
| 2 | BLOCK: findings meet severity threshold or severity is UNKNOWN |
| 3 | INCONCLUSIVE or scanner/report failure: do not approve |
The default threshold is HIGH. UNKNOWN also blocks. The CLI intentionally writes
a report for BLOCK/INCONCLUSIVE results if valid scanner evidence exists;
a scanner execution error returns 3 and does not overwrite previous output.
Use unique output paths in automation, and trust exit codes rather than stale
files. A clean but empty scan is inconclusive. The configuration coverage count
is the number of PASS and FAIL check records, not unique files or guarantees of
complete coverage. The image coverage count is inventory package count, not CVE count.
Configuration exceptions are inconclusive. Any scan can miss unsupported formats,
unknown dependencies, new vulnerabilities or unscanned resources.

## 3. Optional local AI
```bash
ollama list
ollama pull qwen2.5:0.5b  # only if missing
python3.12 -m cloudguard explain reports/opspilot.json --finding 1 --save
```
Use the finding number shown in the CLI or dashboard (1-based). If no findings
exist, there is nothing to explain. The program sends check ID, severity, type,
title, and package/version fields to the local Ollama endpoint on 127.0.0.1:11434.
It does not send source lines, file paths, credentials, or raw scanner reports.
Review AI text as an unverified suggestion. Re-import the updated report to see
it in the dashboard. Use an installed local model, not a cloud-backed model.

## 4. Deploy to local Kubernetes
Start Docker Desktop first. Use the existing OpsPilot kind cluster on an 8 GB Mac
to avoid running two Kubernetes control planes. If it doesn't exist, the launcher
creates it. Stop any previous CloudGuard foreground launcher (port 8090).
```bash
CLOUDGUARD_CLUSTER=opspilot ./start.sh --k8s
```
Or use a separate cluster with `./start.sh --k8s` (more RAM and disk). The command
builds the image, loads it into kind, creates the namespace and token Secret,
deploys the dashboard, waits for rollout and starts a loopback port-forward.
Open http://127.0.0.1:8090 and use the same local token. The Kubernetes dashboard
has its own PVC and database; import reports there again.
Inspect in a second terminal:
```bash
kubectl --context kind-opspilot -n cloudguard get deploy,pods,svc,pvc
```
Ctrl+C stops only the port-forward; the cluster and PVC stay intact.
The local development launcher does **not** approve a production release or bypass
the CI gate. It allows running the tool in an isolated local cluster to inspect
findings, including findings in its own image. Do not expose it on the public internet.

## 5. Integrate with real CI
The supplied workflow runs quality checks, builds the application, scans the actual
repository and built image, then independently verifies imports and PVC persistence
in an isolated kind cluster. Security findings may make the security job red;
that is expected and must not be hidden. Image scanning in CI explicitly selects the
locally built Docker image. Scanners are not mocked in security or deployment jobs.
There is no production deployment configured. Set `CloudGuard CI / security` (use
the exact name shown by your repository) as a required check in branch/release
protection. Make your real deployment job depend on a successful security job.
For another project, invoke the CLI from a trusted CloudGuard checkout or packaged
release pinned to a reviewed commit, not code provided by an untrusted pull request.
For example:
```bash
python3 -m cloudguard config /path/to/actual/checkout -o "$RUNNER_TEMP/config.json"
python3 -m cloudguard image myapp:commit-sha --image-source docker -o "$RUNNER_TEMP/image.json"
```
Keep sensitive reports private by default. Scanner check definitions and CVE databases
change over time; identical source may have different results on subsequent dates.

## 6. Publish
After verifying locally, create a GitHub repository through your existing authenticated
GitHub CLI:
```bash
git init -b main
git add .
git diff --cached --stat
git commit -m "Initial CloudGuard AI security platform"
gh repo create CloudGuard-AI --public --source=. --remote=origin --push
gh run list
```
Use `--private` instead if you do not want the code public. Before publication,
verify staged files exclude tokens, reports, virtual environments, credentials,
and proprietary source. The three explicitly reviewed historical reports under
`docs/evidence/` are intentionally public; private runtime reports under `reports/`
remain ignored. The included MIT license is a suggested open-source choice.
Monitor all three GitHub Actions jobs. Do not publish a production-ready release
claim if the security gate blocks or the Kubernetes job fails.

## 7. Publish the interactive preview (GitHub Pages)

After pushing the public repository, open its GitHub **Settings → Pages**.
Under Build and deployment, choose **Deploy from a branch**, select
`main` and `/docs`, then Save. Wait for the Pages build and open the URL
reported by GitHub. Under the intended account/name this should be
`https://varunkhambayate.github.io/CloudGuard-AI/`.

Only static files in `docs/` are published. Visitors can select the recorded
OpsPilot, base-image and CloudGuard scans, inspect findings, search, filter and
download those deliberately reviewed historical reports without signing in.
They cannot access private scan history, submit uploads, start scans, query
Ollama, or reach the local Kubernetes instance. GitHub Pages does not run
FastAPI, Docker or Kubernetes; its purpose is a no-install portfolio preview.
The snapshots come from the earlier real scans of working copies/the public
base image, not a new scan of the v1.0.1 Git commit and not signed attestations.
Do not place secrets, private reports or tokens in `docs/`.

To refresh the preview after a frontend change, run:
```bash
python3 scripts/build_public_demo.py
python3 scripts/build_public_demo.py --check
node tests/test_public_demo.cjs
```
Only replace `docs/evidence/` files with reviewed public evidence. Never
automatically copy reports from an arbitrary repository to the public site.

For a live online backend demonstration, follow [the live service guide](live-demo/README.md).
For the private local backend, clone this repository and follow sections 1–4.
On macOS, Shift+Command+5 opens screen recording; keep the token and any
private reports off screen. Do not expose port 8090 publicly.

## 8. Verification and limitations
See [docs/validation.md](docs/validation.md) for real scans verified during development,
and [container security remediation](docs/container-security.md) for the candidate
base-image hardening and evidence.
The bundled reports under `reports/verified/` come from actual scans; they are not
preloaded by the private dashboard, mocked, or tracked by Git. The three reviewed
public copies in `docs/evidence/` are tracked for the portfolio preview. Scan again
on your machine for current evidence.

This is a functional **single-operator development environment**, not a production
multi-tenant SaaS or compliance certification. The CI image scan blocked the original Debian-based image. A patched Alpine
base is the remediation candidate; the new images must pass the unchanged HIGH
security gate and the real build/integration checks before release.
The dashboard authenticates with a locally generated token and only permits loopback
hostnames. Kubernetes access is through authorized port-forward, not Internet-facing
HTTP; NetworkPolicy enforcement depends on the CNI. For shared production use add
TLS, identity provider/RBAC, signed scan attestations, secrets management, database
backup/retention, dependency provenance and a reviewed release policy. Imports are
not signed attestations: gate data is recomputed for consistency, not verified
against the original source or scanner. Do not authorize deployment based on a
manually imported report. Secret scanning, live cloud inventory, SAST/DAST,
exception approval workflows and production CD are not part of this version.
