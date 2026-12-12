"""Pinned scanners: one definition for the pipeline, the nightly scan and the verifier.

Trivy and Semgrep are the incumbent tools. They run here exactly as configured
below, from the versions security/install_scanners.sh pins, against a clean
export of the tree (tracked files plus untracked files that are not ignored),
so a local run sees what a fresh checkout would see.

Two profiles:

  gate     the incumbent pass/fail configuration. Its verdict is authoritative
           and nothing in the Droid layer can change it.
  signals  the same tools with every severity and the misconfiguration
           scanner on, feeding the ranked queue. Never a pass/fail gate.

Exit status: 0 no findings, 1 findings, 2 a scanner could not run.
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Literal, overload

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ROOT / ".tools" / "bin"
TIMEOUT_SECONDS = 600
SKIP_DIRS = [".git", ".venv", ".tools", ".security", "screenshots", "assets"]

PROFILES = {
    "gate": {
        "semgrep": ["scan", "--config", "p/owasp-top-ten", "--error", "--metrics=off", "--json", "--quiet"],
        "trivy": ["fs", "--scanners", "vuln,secret", "--severity", "HIGH,CRITICAL", "--exit-code", "1",
                  "--ignore-unfixed", "--format", "json", "--quiet"],
    },
    "signals": {
        "semgrep": ["scan", "--config", "p/default", "--config", "p/owasp-top-ten", "--metrics=off", "--json",
                    "--quiet"],
        "trivy": ["fs", "--scanners", "vuln,secret,misconfig", "--format", "json", "--quiet"],
    },
}
LABELS = {
    ("gate", "semgrep"): "semgrep (p/owasp-top-ten, fail on any finding)",
    ("gate", "trivy"): "trivy (vuln, secret; HIGH, CRITICAL; fixable)",
    ("signals", "semgrep"): "semgrep (p/default + p/owasp-top-ten, all severities)",
    ("signals", "trivy"): "trivy (vuln, secret, misconfig; all severities)",
    ("image", "trivy"): "trivy image (vuln, secret; all severities)",
}


def binary(name: str) -> str | None:
    pinned = TOOLS / name
    if pinned.exists():
        return str(pinned)
    return None


@overload
def git(root: str | Path, *args: str, text: Literal[True] = ...) -> str: ...
@overload
def git(root: str | Path, *args: str, text: Literal[False]) -> bytes: ...
def git(root: str | Path, *args: str, text: bool = True) -> str | bytes:
    out: str | bytes = subprocess.run(["git", *args], cwd=str(root), check=True, capture_output=True,
                                      text=text).stdout
    return out


@contextlib.contextmanager
def scratch_dir(root: str | Path) -> Iterator[Path]:
    # Outside the checkout: Semgrep skips anything the repository's .gitignore
    # covers, and an export inside an ignored directory would scan as empty.
    with tempfile.TemporaryDirectory(prefix="northwind-scan-") as scratch:
        yield Path(scratch)


def export_tree(root: str | Path, destination: str | Path, ref: str | None = None) -> Path:
    """Copy what git would commit into destination: a ref, or the working tree."""
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    if ref:
        archive = git(root, "archive", "--format=tar", ref, text=False)
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            tar.extractall(str(destination), filter="data")
        return destination
    listed = git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
    for name in sorted(set(filter(None, listed.split("\0")))):
        source = Path(root) / name
        if not (source.is_file() or source.is_symlink()):
            continue
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(str(source), str(target), follow_symlinks=False)
    return destination


def cache_dir() -> str:
    path = Path(os.environ.get("NW_TRIVY_CACHE", ROOT / ".tools" / "trivy-cache"))
    path.mkdir(parents=True, exist_ok=True)
    return str(path)


def classify(name: str, profile: str, returncode: int, stdout: str, stderr: str) -> dict[str, Any]:
    """One scanner run as a result. Anything unexpected is an error, never clean."""
    result: dict[str, Any] = {"scanner": name, "profile": profile, "label": LABELS[(profile, name)], "status": "error",
              "payload": None, "count": 0, "detail": ""}
    try:
        payload = json.loads(stdout)
    except ValueError:
        tail = (stderr or stdout or "").strip().splitlines()[-1:] or ["no output"]
        result["detail"] = f"exit {returncode}: {tail[0][:300]}"
        return result
    if name == "semgrep":
        count = len(payload.get("results", []))
        if not payload.get("paths", {}).get("scanned"):
            result["detail"] = "semgrep scanned no files"
            return result
        errors = [e for e in payload.get("errors", []) if e.get("level") == "error"]
        if errors:
            result["detail"] = "semgrep reported errors: " + str(errors[0].get("message", ""))[:200]
            return result
    else:
        count = 0
        for r in payload.get("Results") or []:
            count += len(r.get("Vulnerabilities") or []) + len(r.get("Secrets") or [])
            count += sum(1 for m in r.get("Misconfigurations") or [] if m.get("Status", "FAIL") == "FAIL")
    gate = profile == "gate"
    expected_codes = {0, 1} if gate else {0}
    if returncode not in expected_codes or (gate and (returncode == 1) != (count > 0)):
        result["detail"] = f"exit {returncode} with {count} findings parsed"
        return result
    result.update(payload=payload, count=count, status="findings" if count else "clean")
    return result


def run(name: str, profile: str, target: str, timeout: int = TIMEOUT_SECONDS) -> dict[str, Any]:
    exe = binary(name)
    label = LABELS[(profile, name)]
    if not exe:
        return {"scanner": name, "profile": profile, "label": label, "status": "error", "payload": None,
                "count": 0, "detail": f"{name} is not installed; run security/install_scanners.sh"}
    if profile == "image":
        command = [exe, "image", "--scanners", "vuln,secret", "--format", "json", "--quiet",
                   "--cache-dir", cache_dir(), target]
        cwd = None
    elif name == "trivy":
        command = [exe, *PROFILES[profile]["trivy"], "--cache-dir", cache_dir()]
        for skip in SKIP_DIRS:
            command += ["--skip-dirs", skip]
        command.append(".")
        cwd = target
    else:
        command = [exe, *PROFILES[profile]["semgrep"]]
        for skip in SKIP_DIRS:
            command += ["--exclude", skip]
        command.append(".")
        cwd = target
    env = dict(os.environ, SEMGREP_SEND_METRICS="off", SEMGREP_ENABLE_VERSION_CHECK="0")
    try:
        done = subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        return {"scanner": name, "profile": profile, "label": label, "status": "error", "payload": None,
                "count": 0, "detail": f"timed out after {timeout} seconds"}
    return classify(name, profile, done.returncode, done.stdout, done.stderr)


def scan(root: str | Path, names: list[str], profile: str = "gate", ref: str | None = None) -> list[dict[str, Any]]:
    with scratch_dir(root) as scratch:
        tree = export_tree(root, scratch / "tree", ref)
        return [run(name, profile, str(tree)) for name in names]


def render(result: dict[str, Any]) -> str:
    if result["status"] == "error":
        return f"{result['label']}: could not run: {result['detail']}"
    if not result["count"]:
        return f"{result['label']}: no findings"
    return f"{result['label']}: {result['count']} finding{'s' if result['count'] != 1 else ''}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("scanner", nargs="+", choices=["semgrep", "trivy"])
    parser.add_argument("--profile", choices=["gate", "signals"], default="gate")
    parser.add_argument("--image", help="scan this image (repo@sha256:...) with trivy instead of the tree")
    parser.add_argument("--ref", help="scan this commit instead of the working tree")
    parser.add_argument("--out-dir", type=Path, help="write <profile>-<scanner>.json results here")
    args = parser.parse_args(argv)
    if args.image:
        results = [run("trivy", "image", args.image)]
    else:
        results = scan(ROOT, args.scanner, args.profile, args.ref)
    status = 0
    for result in results:
        print(render(result), flush=True)
        if args.out_dir:
            args.out_dir.mkdir(parents=True, exist_ok=True)
            (args.out_dir / f"{result['profile']}-{result['scanner']}.json").write_text(json.dumps(result) + "\n")
        status = max(status, {"clean": 0, "findings": 1, "error": 2}[result["status"]])
    return status


if __name__ == "__main__":
    sys.exit(main())
