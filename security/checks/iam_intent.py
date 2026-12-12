"""IAM intent: the Terraform test that pins what each workload role may read.

infra/terraform/tests/least_privilege.tftest.hcl runs against mock providers,
so it needs no AWS access and reads no state. It runs on a clean copy of the
Terraform tree. Each failed assertion is a Droid signal; a test that cannot
run is reported as an error, never as clean.

    python -m security.checks.iam_intent --out .security/out/droid-iam-intent.json
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
TREE = ROOT / "infra" / "terraform"
FAIL = re.compile(r"^\s*run \"([^\"]+)\"\.\.\. fail", re.M)


def terraform() -> str | None:
    for candidate in (os.environ.get("TERRAFORM"), shutil.which("terraform"),
                      os.path.expanduser("~/.local/bin/terraform")):
        if candidate and os.access(candidate, os.X_OK):
            return candidate
    return None


def run(timeout: int = 600) -> dict[str, Any]:
    exe = terraform()
    label = "Droid IAM intent test (least_privilege.tftest.hcl, mock providers)"
    if not exe:
        return {"check": "iam-intent", "label": label, "status": "error", "detail": "terraform is not installed",
                "signals": []}
    env = dict(os.environ, TF_IN_AUTOMATION="1", TF_PLUGIN_CACHE_DIR=str(ROOT / ".tools" / "tf-plugins"))
    Path(env["TF_PLUGIN_CACHE_DIR"]).mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="northwind-iam-") as tmp:
        work = Path(tmp) / "terraform"
        shutil.copytree(TREE, work, ignore=shutil.ignore_patterns(".terraform", "*.tfstate*", "*.tfplan"))
        output = ""
        for args in (["init", "-input=false", "-backend=false", "-no-color"], ["test", "-no-color"]):
            try:
                done = subprocess.run([exe, f"-chdir={work}", *args], capture_output=True, text=True,
                                      timeout=timeout, env=env)
            except subprocess.TimeoutExpired:
                return {"check": "iam-intent", "label": label, "status": "error",
                        "detail": f"terraform {args[0]} timed out", "signals": []}
            output += done.stdout + done.stderr
            if done.returncode and args[0] == "init":
                return {"check": "iam-intent", "label": label, "status": "error",
                        "detail": "terraform init failed: " + output.strip().splitlines()[-1][:200], "signals": []}
    failed = FAIL.findall(output)
    passed = len(re.findall(r"run \"[^\"]+\"\.\.\. pass", output))
    errors = [line.strip() for line in output.splitlines() if line.startswith("Error:")]
    if failed and errors and not any("Test assertion failed" in e for e in errors):
        return {"check": "iam-intent", "label": label, "status": "error",
                "detail": "the test could not evaluate its assertions: " + errors[0][:200], "signals": []}
    if done.returncode and not failed:
        return {"check": "iam-intent", "label": label, "status": "error",
                "detail": "terraform test failed without a failed run: " + output.strip().splitlines()[-1][:200],
                "signals": []}
    # With -no-color, each failed assertion prints its error_message on the line after the source excerpt.
    messages = sorted({m.strip() for m in re.findall(r"^\s*Error: Test assertion failed\n(?:.*\n){1,8}?\n(.+)$", output, re.M)})
    signals = [{"rule": f"iam-intent/{name}", "severity": "HIGH", "kind": "iam",
                "title": f"Workload role exceeds its intended access ({name})",
                "path": "infra/terraform/modules/environment/main.tf",
                "message": "; ".join(messages[:3]) or f"run {name} failed", "facts": messages[:5],
                "demonstrated": False, "origin": "repo"} for name in failed]
    return {"check": "iam-intent", "label": label, "status": "findings" if failed else "clean",
            "detail": f"{passed} runs passed, {len(failed)} failed", "signals": signals}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    doc = run()
    print(f"{doc['label']}: {doc['status']} ({doc.get('detail', '')})")
    for s in doc["signals"]:
        print(f"  FAIL {s['rule']}: {s['message']}")
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(doc, indent=1) + "\n")
    return {"clean": 0, "findings": 1, "error": 2}[doc["status"]]


if __name__ == "__main__":
    sys.exit(main())
