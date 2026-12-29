FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && groupadd -g 10001 cloudguard && useradd -u 10001 -g 10001 -M cloudguard
COPY cloudguard ./cloudguard
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 CLOUDGUARD_DB=/data/reports.sqlite3
USER 10001:10001
EXPOSE 8090
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["python","-c","import urllib.request; urllib.request.urlopen('http://127.0.0.1:8090/health',timeout=3)"]
CMD ["python","-m","uvicorn","cloudguard.dashboard:create_app","--factory","--host","0.0.0.0","--port","8090","--no-proxy-headers"]
