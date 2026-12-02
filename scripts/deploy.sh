#!/usr/bin/env bash
# Deploy the NorthWind workloads to the cluster in the current kube context.
#
#   AWS_PROFILE=demo-admin scripts/deploy.sh [IMAGE@sha256:...]
#
# With an image argument, the digest in deploy/k8s/kustomization.yaml is updated
# first, so the repository always records what is running.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
K8S="$ROOT/deploy/k8s"
NS=northwind

if [ $# -ge 1 ]; then
  image="$1"
  case "$image" in
    *@sha256:*) ;;
    *) echo "image must be pinned by digest (repo@sha256:...)" >&2; exit 2 ;;
  esac
  sed -i -E "s|^(\s+newName: ).*|\1${image%@*}|; s|^(\s+digest: ).*|\1${image#*@}|" \
    "$K8S/kustomization.yaml" "$ROOT/deploy/staging/kustomization.yaml"
fi

kubectl apply -f "$K8S/base.yaml"

# Shared bearer token between the workspace and the agents. Generated once and
# never printed; delete the Secret and restart the pods to rotate it.
if ! kubectl -n "$NS" get secret northwind-agent-token >/dev/null 2>&1; then
  python3 -c 'import secrets, sys; sys.stdout.write(secrets.token_urlsafe(32))' |
    kubectl -n "$NS" create secret generic northwind-agent-token --from-file=token=/dev/stdin >/dev/null
  echo "created secret/northwind-agent-token"
fi

kubectl apply -k "$K8S"
for d in workspace support-agent reporting-agent; do
  kubectl -n "$NS" rollout status "deployment/$d" --timeout=300s
done

alb=""
for _ in $(seq 1 60); do
  alb="$(kubectl -n "$NS" get ingress workspace -o jsonpath='{.status.loadBalancer.ingress[0].hostname}' 2>/dev/null || true)"
  [ -n "$alb" ] && break
  sleep 5
done
name="$(kubectl -n "$NS" get ingress workspace -o jsonpath='{.spec.rules[0].host}')"
echo "workspace: https://${name}/ (ALB ${alb:-<pending>}; the ${name} CNAME must point here)"
