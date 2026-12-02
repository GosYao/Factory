#!/usr/bin/env bash
# Install the pinned scanners into .tools/ (git-ignored).
#
# The pull-request pipeline, the nightly scan, the verifier and a laptop all
# run these exact versions. The Trivy archive is checked against its published
# SHA-256 before it is unpacked.
#
#   security/install_scanners.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TOOLS="$ROOT/.tools"
TRIVY_VERSION=0.77.0
TRIVY_SHA256=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
SEMGREP_VERSION=1.187.0
PYTHON="${PYTHON:-python3}"

mkdir -p "$TOOLS/bin"

if [ "$("$TOOLS/bin/trivy" --version 2>/dev/null | head -1)" != "Version: $TRIVY_VERSION" ]; then
  work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT
  curl -fsSL -o "$work/trivy.tar.gz" \
    "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"
  echo "$TRIVY_SHA256  $work/trivy.tar.gz" | sha256sum -c --quiet -
  tar -xzf "$work/trivy.tar.gz" -C "$work" trivy
  install -m 0755 "$work/trivy" "$TOOLS/bin/trivy"
fi

if [ "$("$TOOLS/semgrep/bin/semgrep" --version 2>/dev/null)" != "$SEMGREP_VERSION" ]; then
  "$PYTHON" -m venv "$TOOLS/semgrep"
  "$TOOLS/semgrep/bin/python" -m pip install --quiet --disable-pip-version-check "semgrep==$SEMGREP_VERSION"
fi
ln -sf ../semgrep/bin/semgrep "$TOOLS/bin/semgrep"

echo "trivy $("$TOOLS/bin/trivy" --version | head -1 | cut -d' ' -f2), semgrep $("$TOOLS/bin/semgrep" --version)"
