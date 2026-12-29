#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
umask 077
mkdir -p .cloudguard
if [ ! -s .cloudguard/token ]; then python3 -c 'import secrets; print(secrets.token_urlsafe(36))' > .cloudguard/token; fi
if [ "${1:-}" = "--k8s" ]; then
  bash scripts/deploy-kind.sh
  echo 'CloudGuard dashboard: http://127.0.0.1:8090'
  echo 'Browser username: cloudguard'
  echo 'Password: run cat .cloudguard/token in a separate terminal'
  exec kubectl --context "kind-${CLOUDGUARD_CLUSTER:-cloudguard}" -n cloudguard port-forward --address 127.0.0.1 svc/dashboard 8090:8090
elif [ "$#" -ne 0 ]; then
  echo "Usage: ./start.sh [--k8s]" >&2
  exit 1
fi
if [ ! -x .venv/bin/python ]; then
  if command -v python3.12 >/dev/null 2>&1; then
    python3.12 -m venv .venv
  else
    python3 -m venv .venv
  fi
fi
.venv/bin/python -m pip install -r requirements.txt
echo 'CloudGuard dashboard: http://127.0.0.1:8090'
echo 'Browser username: cloudguard'
echo 'Password: run cat .cloudguard/token in a separate terminal'
exec .venv/bin/python -m uvicorn cloudguard.dashboard:create_app --factory --host 127.0.0.1 --port 8090 --no-proxy-headers
