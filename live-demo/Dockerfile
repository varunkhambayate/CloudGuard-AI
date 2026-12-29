# Source rebuild of Trivy v0.77.0, using the upstream release commit and
# security-patched Go toolchain and modules. This is not an official Trivy binary.
FROM --platform=$BUILDPLATFORM debian:trixie-slim AS scanner
ARG BUILDARCH
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl patch && rm -rf /var/lib/apt/lists/*
RUN set -eux; case "$BUILDARCH" in \
      amd64) sha=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91 ;; \
      arm64) sha=6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb ;; \
      *) echo "Unsupported build architecture: $BUILDARCH"; exit 1 ;; \
    esac; \
    curl -fsSL "https://go.dev/dl/go1.27.5.linux-${BUILDARCH}.tar.gz" -o /tmp/go.tgz; \
    printf '%s  %s\n' "$sha" /tmp/go.tgz | sha256sum -c -; \
    tar -xzf /tmp/go.tgz -C /usr/local; rm /tmp/go.tgz
ENV PATH=/usr/local/go/bin:$PATH GOTOOLCHAIN=local GOSUMDB=sum.golang.org GOPROXY=https://proxy.golang.org GOMAXPROCS=3 CGO_ENABLED=0
WORKDIR /src
RUN curl -fsSL https://codeload.github.com/aquasecurity/trivy/tar.gz/4443afacf0ed5869ea54462418ba06d9aaecdc0d -o /tmp/trivy-source.tgz \
    && printf '%s  %s\n' ddcc9afd174672a7eabb56c2233f374faffdf1af8800ee4e2cf8dcc38a16501b /tmp/trivy-source.tgz | sha256sum -c - \
    && tar -xzf /tmp/trivy-source.tgz --strip-components=1 -C /src \
    && rm /tmp/trivy-source.tgz
COPY live-demo/trivy-module-update.patch /tmp/trivy-module-update.patch
RUN set -eux; patch -p1 < /tmp/trivy-module-update.patch; \
    GOOS=linux GOARCH="$TARGETARCH" go build -mod=readonly -buildvcs=false -p=3 -trimpath \
      -ldflags='-s -w -X github.com/aquasecurity/trivy/pkg/version/app.ver=0.77.0' \
      -o /usr/local/bin/trivy ./cmd/trivy/; \
    go mod verify; \
    go version -m /usr/local/bin/trivy > /tmp/scanner-build.txt; \
    grep -F 'go1.27.5' /tmp/scanner-build.txt; \
    grep -F 'golang.org/x/net' /tmp/scanner-build.txt | grep -F 'v0.64.0'; \
    grep -F 'golang.org/x/crypto' /tmp/scanner-build.txt | grep -F 'v0.60.0'

FROM python:3.12-alpine@sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc
WORKDIR /app
RUN apk upgrade --no-cache && apk add --no-cache libseccomp
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && addgroup -g 10001 cloudguard && adduser -D -H -u 10001 -G cloudguard cloudguard
COPY --from=scanner /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=scanner /src/LICENSE /src/NOTICE /usr/share/licenses/trivy/
COPY --from=scanner /tmp/scanner-build.txt /usr/share/licenses/trivy/scanner-build.txt
COPY cloudguard ./cloudguard
COPY live-demo ./live_demo
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 CLOUDGUARD_TRIVY_BUILD="Source rebuild: Go 1.27.5, x/net 0.64.0, x/crypto 0.60.0"
USER 10001:10001
EXPOSE 10000
CMD ["sh", "-c", "exec python -m uvicorn live_demo.server:app --host 0.0.0.0 --port ${PORT:-10000} --workers 1 --no-proxy-headers"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('PORT','10000')+'/health',timeout=3)"]
