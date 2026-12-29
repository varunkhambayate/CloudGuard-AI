# Development verification — 28 December 2026

Real Trivy 0.77.0 binary downloaded from the official release, checked against
the published SHA-256, executed directly. No simulated scans.

| Actual scan | Coverage | Findings | Gate |
|---|---:|---|---|
| Existing OpsPilot workspace infrastructure repository | 288 check results | 2 HIGH | BLOCK (2) |
| Registry image python:3.12-slim (digest df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76) | 88 packages | 241 (53 HIGH, 88 MEDIUM, 69 LOW, 31 UNKNOWN) | BLOCK (2) |
| CloudGuard infrastructure | 126 check results | 0 | PASS (0) |

Both OpsPilot findings were Trivy KSV-0014, root filesystem not read-only, in
the demo and monitor manifests. These are configuration scanner findings, not
evidence of an exploited service. OpsPilot was not changed. The actual
python:3.12-alpine comparison also blocked (4 HIGH, 1 UNKNOWN among 20 findings);
switching tags simply to hide findings was not used as a fix.

16 automated contract/API tests passed. Actual FastAPI application launched
with a temporary SQLite DB and generated local token. Using live HTTP requests,
three real reports were imported, retrieved, and verified unchanged after a
server restart. HTML assets and unauthorized requests were checked. JavaScript
syntax and YAML/shell structure checks passed. Browser rendering could not be
verified: the execution host lacked a usable Chromium executable and browser
download was denied. Docker Engine, Kubernetes and Ollama were not available
on the execution host, so those integration paths require local/CI verification.
The base image scan is not a scan of the final built CloudGuard image. The
CI workflow scans that actual image when Docker is available.

Automated tests use minimal contract fixtures only for parser and API edge cases.
The private shipping UI does not create test data, preload reports, or simulate results.

## v1.0.1 portfolio preview (29 December 2026)

The read-only public preview reuses the actual dashboard frontend and three
reviewed historical reports from the scans above. Node-based DOM logic checks
passed for report selection, severity filters, search, paging, finding details,
read-only behavior, and no backend network requests. Build reproducibility and
the 16 Python checks passed again. The preview does not run new scans or AI.
Browser layout, Mac Kubernetes deployment and actual GitHub Pages publishing
still need verification; no new Trivy scan was conducted for v1.0.1.

