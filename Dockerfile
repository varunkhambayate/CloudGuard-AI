FROM python:3.12-alpine@sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc
WORKDIR /app
RUN apk upgrade --no-cache
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && addgroup -g 10001 cloudguard && adduser -D -H -u 10001 -G cloudguard cloudguard
COPY cloudguard ./cloudguard
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 CLOUDGUARD_DB=/data/reports.sqlite3
USER 10001:10001
EXPOSE 8090
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["python","-c","import urllib.request; urllib.request.urlopen('http://127.0.0.1:8090/health',timeout=3)"]
CMD ["python","-m","uvicorn","cloudguard.dashboard:create_app","--factory","--host","0.0.0.0","--port","8090","--no-proxy-headers"]
