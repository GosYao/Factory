#!/usr/bin/env bash
# Build the NorthWind image without Docker and push it to ECR.
#
# The base image is pinned by digest. Python packages come from pinned wheels
# for linux/amd64 and CPython 3.12. The app layer has fixed ownership and
# timestamps, so the same commit produces the same layer.
#
#   AWS_PROFILE=demo-admin scripts/build_image.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REGION="${AWS_REGION:-ca-central-1}"
ACCOUNT="${ACCOUNT:-$(aws sts get-caller-identity --query Account --output text)}"
REGISTRY="$ACCOUNT.dkr.ecr.$REGION.amazonaws.com"
REPO="${REPO:-$REGISTRY/northwind/agent-workspace}"
# python:3.12-slim for linux/amd64. A base-image refresh changes only this digest.
BASE="${BASE:-public.ecr.aws/docker/library/python:3.12-slim@sha256:4a68d3169325c47e1bafbb86425220f03fbdff6f079a419e8d39407183288217}"
PIP="${PIP:-python3 -m pip}"
CRANE="${CRANE:-crane}"

TAG="${TAG:-$(git -C "$ROOT" rev-parse --short=12 HEAD)}"
if [ -n "$(git -C "$ROOT" status --porcelain -- app)" ]; then
  TAG="$TAG-dirty-$(date -u +%Y%m%d%H%M%S)"
fi

BASE_DIGEST="$($CRANE digest --platform linux/amd64 "$BASE")"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/root/app/site-packages"

$PIP install --quiet --no-deps --no-compile --only-binary=:all: \
  --platform manylinux_2_28_x86_64 --platform manylinux2014_x86_64 \
  --python-version 3.12 --implementation cp --abi cp312 \
  --target "$work/root/app/site-packages" -r "$ROOT/app/requirements.txt"
cp -r "$ROOT/app/northwind" "$work/root/app/"
find "$work/root" -name __pycache__ -prune -exec rm -rf {} +
chmod -R u=rwX,go=rX "$work/root"
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 -C "$work/root" -cf "$work/app.tar" app

aws ecr get-login-password --region "$REGION" | $CRANE auth login "$REGISTRY" -u AWS --password-stdin >/dev/null
$CRANE mutate "${BASE%@*}@$BASE_DIGEST" --platform linux/amd64 \
  --append "$work/app.tar" \
  --workdir /app --user 10001:10001 \
  --env PYTHONPATH=/app/site-packages:/app --env PYTHONDONTWRITEBYTECODE=1 --env PYTHONUNBUFFERED=1 \
  --entrypoint python,-m,northwind --cmd workspace \
  --label org.opencontainers.image.source=https://github.com/gosYao/factory \
  --label org.opencontainers.image.revision="$(git -C "$ROOT" rev-parse HEAD)" \
  --label org.opencontainers.image.base.digest="$BASE_DIGEST" \
  -t "$REPO:$TAG" >/dev/null
DIGEST="$($CRANE digest "$REPO:$TAG")"
echo "$REPO@$DIGEST"
