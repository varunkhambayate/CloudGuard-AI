#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
for tool in docker kind kubectl python3; do command -v "$tool" >/dev/null || { echo "Install $tool first." >&2; exit 1; }; done
docker info >/dev/null
# Use existing OpsPilot cluster by setting CLOUDGUARD_CLUSTER=opspilot.
cluster="${CLOUDGUARD_CLUSTER:-cloudguard}"
[[ "$cluster" =~ ^[a-z0-9][a-z0-9-]*$ ]] || { echo "Invalid kind cluster name" >&2; exit 1; }
context="kind-$cluster"
umask 077
mkdir -p .cloudguard
if [ ! -s .cloudguard/token ]; then python3 -c 'import secrets; print(secrets.token_urlsafe(36))' > .cloudguard/token; fi
if ! kind get clusters | grep -Fxq "$cluster"; then kind create cluster --name "$cluster"; fi
# Docker Desktop may leave an existing kind cluster stopped. Resume its nodes
# instead of deleting the cluster (which would discard persisted reports).
while IFS= read -r node; do
  [ -n "$node" ] || continue
  if [ "$(docker inspect --format '{{.State.Running}}' "$node")" != "true" ]; then
    docker start "$node"
  fi
done < <(kind get nodes --name "$cluster")
ready=0
for attempt in $(seq 1 30); do
  if kubectl --context "$context" --request-timeout=3s get nodes >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 2
done
[ "$ready" = 1 ] || { echo "Kubernetes API not reachable for $context. Check Docker Desktop and kind get clusters." >&2; exit 1; }
kubectl --context "$context" wait --for=condition=Ready nodes --all --timeout=120s
docker build -t cloudguard-ai:1.0.1 .
kind load docker-image cloudguard-ai:1.0.1 --name "$cluster"
kubectl --context "$context" create namespace cloudguard --dry-run=client -o yaml | kubectl --context "$context" apply -f -
kubectl --context "$context" -n cloudguard create secret generic dashboard-auth --from-file=token=.cloudguard/token --dry-run=client -o yaml | kubectl --context "$context" apply -f -
kubectl --context "$context" apply -f k8s/cloudguard.yaml
kubectl --context "$context" -n cloudguard rollout restart deployment/dashboard
kubectl --context "$context" -n cloudguard rollout status deployment/dashboard --timeout=120s
kubectl --context "$context" -n cloudguard get pods,svc,pvc
echo "Run: kubectl --context $context -n cloudguard port-forward --address 127.0.0.1 svc/dashboard 8090:8090"
