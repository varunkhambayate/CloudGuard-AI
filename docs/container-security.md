# Container security remediation candidate

The CloudGuard CI run 52533689646 passed the quality and Kubernetes jobs and the configuration scan. The image scan correctly failed with exit code 2: 241 findings in the Debian-based image, including HIGH findings. The earlier saved Debian base image scan reported 53 HIGH and 31 UNKNOWN findings and no fixed-version entries for those findings.

## Candidate update (requires CI validation)

- Use the official Python 3.12 Alpine image, pinned to multi-platform digest `sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc` for both runtime images.
- Upgrade installed Alpine packages during the build and install `libseccomp` for the live scanner's network restriction. Keep non-root UID/GID 10001. Maintain all existing pinned Python dependencies, SQLite persistence, ports and startup commands.
- Scan **both built images** in CI. Upload reports even when the security gate blocks. Keep the HIGH threshold, UNKNOWN handling and existing nonzero exit codes. There are no ignored CVEs or bypasses.

## Evidence collected 29 December 2026

Real Trivy 0.77.0 scans of the candidate base digest on linux/amd64 and linux/arm64 each found 20 vulnerabilities: 4 HIGH, 1 UNKNOWN, 11 MEDIUM and 4 LOW. All five blocking findings on each architecture had fixed versions in the scanner database. Both official Alpine v3.25 package indexes contained versions meeting or exceeding the reported fixed versions for busybox, busybox-binsh, ssl_client, krb5-libs and sqlite-libs. Pydantic-core 2.50.5 publishes Python 3.12 musllinux wheels for both architectures.

This is evidence that the remediation is plausible, not evidence that the newly built application images are clean. The final builds, security scans and Kubernetes smoke tests must all pass in CI. `apk upgrade` can introduce changes and the vulnerability database can change. If the gate still blocks, inspect the uploaded reports and address the remaining findings; do not lower or bypass the gate. The existing public deployment is independent of this candidate branch and is not certified production-safe. Do not deploy the candidate on the public service until its checks pass.

## Scanner-binary findings and source rebuild

CI run [52537766989](https://github.com/varunkhambayate/CloudGuard-AI/actions/runs/52537766989) verified the patched Alpine private application image: PASS, six lower-severity findings, 52 package records. Quality and Kubernetes integration jobs passed. The newly added live-image scan BLOCKED: 14 findings, including six HIGH findings in Trivy's embedded Go dependencies. The saved CI artifact provided the exact installed and fixed versions.

The next candidate rebuilds upstream Trivy v0.77.0 commit `4443afacf0ed5869ea54462418ba06d9aaecdc0d` from source (SHA-256 verified source archive), using official Go 1.27.5 archives with verified checksums. A minimal locked module patch changes `golang.org/x/net` to v0.64.0 and its required `golang.org/x/crypto` version to v0.60.0. The Dockerfile verifies the binary's embedded build information, preserves upstream licensing, and the CI job tests offline configuration checks and scans both final images using the unchanged HIGH gate. The source-built binary is not an upstream official release artifact. Neither the candidate image nor the public deployment is certified vulnerability-free; the actual CI run must pass before migration to main. The Render blueprint now specifies `autoDeployTrigger: checksPass`.

The patched linux/amd64 scanner was compiled successfully in the development environment. `go mod verify` passed; `go version -m` confirmed Go 1.27.5 and x/net v0.64.0. A real Trivy root filesystem scan of the isolated rebuilt binary detected 380 Go package records and reported zero vulnerabilities. The rebuilt scanner also completed a pinned OpsPilot configuration scan (288 records, two HIGH findings, BLOCK) and a custom `docker/getting-started` scan (27 records, three findings, BLOCK), with network isolation on the custom scanner. The full updated repository configuration scan returned PASS with 153 check records and zero findings; 32 unit/API tests passed. These are point-in-time results on the tested binary and source. CI must still build and scan both final runtime images, and the cloud service must be redeployed and checked.
