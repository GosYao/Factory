#!/usr/bin/env bash
# Deploy the staging copy of NorthWind (namespace northwind-staging) with the
# image production runs, then load staging's synthetic data.
#
#   AWS_PROFILE=demo-admin scripts/deploy_staging.sh [--seed]
#
# Staging has no Ingress and no demo account. Its staff passwords are its own
# (Secrets Manager northwind-staging/staff-initial-credentials).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NS=northwind-staging
render() { kubectl kustomize --load-restrictor LoadRestrictionsNone "$ROOT/deploy/staging"; }

# The Namespace goes first (with its labels from the base manifests) so the
# server-side dry run below can resolve namespaced objects.
render | python3 -c '
import sys
docs = sys.stdin.read().split("\n---\n")
sys.stdout.write("\n---\n".join(d for d in docs if "\nkind: Namespace\n" in "\n" + d + "\n"))
' | kubectl apply -f - >/dev/null
render | kubectl apply -f - --dry-run=server >/dev/null

if ! kubectl -n "$NS" get secret northwind-agent-token >/dev/null 2>&1; then
  python3 -c 'import secrets, sys; sys.stdout.write(secrets.token_urlsafe(32))' |
    kubectl -n "$NS" create secret generic northwind-agent-token --from-file=token=/dev/stdin >/dev/null
  echo "created secret/northwind-agent-token in $NS"
fi

render | kubectl apply -f -
for d in workspace support-agent reporting-agent; do
  kubectl -n "$NS" rollout status "deployment/$d" --timeout=300s
done

if [ "${1:-}" = "--seed" ]; then
  python3 "$ROOT/scripts/seed.py" --prefix northwind-staging --data --workspace --no-demo
fi
