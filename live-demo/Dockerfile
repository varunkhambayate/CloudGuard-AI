FROM debian:trixie-slim AS scanner
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*
RUN set -eux; case "$TARGETARCH" in \
      amd64) arch=64bit; sha=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6 ;; \
      arm64) arch=ARM64; sha=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595 ;; \
      *) echo "Unsupported architecture: $TARGETARCH"; exit 1 ;; \
    esac; \
    curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-${arch}.tar.gz" -o /tmp/trivy.tar.gz; \
    printf '%s  %s\n' "$sha" /tmp/trivy.tar.gz | sha256sum -c -; \
    tar -xzf /tmp/trivy.tar.gz -C /usr/local/bin trivy; \
    /usr/local/bin/trivy --version

FROM python:3.12-alpine@sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc
WORKDIR /app
RUN apk upgrade --no-cache && apk add --no-cache libseccomp
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && addgroup -g 10001 cloudguard && adduser -D -H -u 10001 -G cloudguard cloudguard
COPY --from=scanner /usr/local/bin/trivy /usr/local/bin/trivy
COPY cloudguard ./cloudguard
COPY live-demo ./live_demo
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
EXPOSE 10000
CMD ["sh", "-c", "exec python -m uvicorn live_demo.server:app --host 0.0.0.0 --port ${PORT:-10000} --workers 1 --no-proxy-headers"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('PORT','10000')+'/health',timeout=3)"]
