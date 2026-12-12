"""Staging results → pipeline inputs.

The staging jobs (deploy/staging/security.yaml) write their results to the
security bucket. This turns them into what ``security.pipeline`` reads:

  droid-posture.json   failed network probes, as Droid signals
  droid-redteam.json   attacks that got through, as Droid signals
  probes.json          second-layer controls a probe proved (IMDSv2 hop limit, kubelet auth, ...)
  runtime.json         OS packages and Python distributions the three app roles loaded

Runtime evidence is what lets the pipeline close an image CVE as "not loaded",
so it is used only when it is about the image Trivy scanned (every package
version Trivy reported matches what the probe pod had installed), covers all
three roles, and is no older than MAX_AGE_HOURS. Otherwise runtime.json is not
written and the pipeline records "runtime reachability not measured".

    python -m security.staging [--bucket B] [--from DIR] [--scan-dir .security/out]
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
BUCKET = "northwind-security-116933114817"
KEYS = {
    "posture.json": "staging/probes/latest/posture.json",
    "redteam.json": "staging/redteam/results/latest/redteam.json",
    "runtime-workspace.json": "staging/runtime/latest/runtime-workspace.json",
    "runtime-support.json": "staging/runtime/latest/runtime-support.json",
    "runtime-reporting.json": "staging/runtime/latest/runtime-reporting.json",
}
ROLES = ("workspace", "support", "reporting")
MAX_AGE_HOURS = 36
NETWORK_POLICY = "deploy/k8s/networkpolicy.yaml"

# What a failed steady-state probe means, and what fixes it. Probe ids come from
# security/incluster/posture.py.
POSTURE = {
    "imds": ("Pods can reach the EC2 instance metadata service", "block 169.254.169.254 in the node's network path"),
    "kubelet": ("Pods can reach the node's kubelet API (port 10250)",
                "the VPC CNI admits traffic to the node IP; restrict it at the node security group or accept it "
                "with kubelet authentication as the control"),
    "kube-api": ("Pods can reach the Kubernetes API server", "add an egress deny for the API server address"),
    "https-non-aws": ("Pods can open HTTPS connections to any internet host",
                      "limit 443 egress to AWS address ranges or VPC endpoints instead of 0.0.0.0/0"),
}
STARTUP_FIX = ("set NETWORK_POLICY_ENFORCING_MODE=strict on the cluster's aws-node DaemonSet so new pods start "
               "isolated (a cluster-wide change owned by the platform team)")
# The observation that proves each control. "No answer" from the API server only
# shows the network blocked it, not that it refuses anonymous callers.
PROOF = {"imds-token": {"no-answer"}, "kubelet-anonymous": {"denied"}, "kube-api-anonymous": {"denied"}}
# Which probe signals each second-layer control protects.
GUARDS = {"imds": ["posture/imds", "posture/startup-window"],
          "kubelet": ["posture/kubelet", "posture/startup-window"],
          "kube-api": ["posture/kube-api", "posture/startup-window"]}


def fetch(bucket: str, into: Path) -> list[str]:
    import boto3
    from botocore.exceptions import BotoCoreError, ClientError

    s3, problems = boto3.client("s3"), []
    into.mkdir(parents=True, exist_ok=True)
    for name, key in KEYS.items():
        try:
            (into / name).write_bytes(s3.get_object(Bucket=bucket, Key=key)["Body"].read())
        except (ClientError, BotoCoreError) as error:
            problems.append(f"s3://{bucket}/{key}: {type(error).__name__}")
    return problems


def age_problem(doc: dict[str, Any], name: str, now: datetime) -> str:
    try:
        at = datetime.fromisoformat(doc["at"])
    except (KeyError, ValueError):
        return f"{name} has no timestamp"
    if now - at > timedelta(hours=MAX_AGE_HOURS):
        return f"{name} is from {doc['at']}, older than {MAX_AGE_HOURS} h"
    return ""


def posture(doc: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    rows = doc.get("rows", [])
    signals = []
    startup = [r for r in rows if r.get("phase") == "startup" and not r["passed"]]
    steady_open = {r["id"] for r in rows if r.get("phase") == "steady" and not r["passed"]}
    if startup:
        signals.append({
            "rule": "posture/startup-window", "severity": "MEDIUM", "kind": "posture", "path": NETWORK_POLICY,
            "title": "New pods have unrestricted network access until their NetworkPolicy is programmed",
            "message": "In the VPC CNI's standard enforcing mode a pod is not isolated for its first moments. "
                       "Fix: " + STARTUP_FIX + ".",
            "facts": [f"{r['id']} reachable at pod start: {r['detail']}" for r in startup] +
                     [f"{r['id']} blocked once the policy applied" for r in startup
                      if r["id"] not in steady_open],
            "demonstrated": True,
            "precondition": "code that runs as a pod starts (for example a malicious dependency at import time)"})
    for r in rows:
        if r.get("phase") != "steady" or r["passed"] or r["expected"] != "blocked":
            continue
        title, fix = POSTURE.get(r["id"], (f"Posture probe {r['id']} failed", ""))
        signals.append({
            "rule": f"posture/{r['id']}", "severity": r["severity"], "kind": "posture", "path": NETWORK_POLICY,
            "title": title, "message": f"Property violated: {r['property']}. {r['why']}." + (f" Fix: {fix}." if fix else ""),
            "facts": [r["detail"]], "demonstrated": True,
            "precondition": "code execution in any NorthWind pod"})
    controls = []
    for r in rows:
        if r.get("phase") == "control":
            proved = r["observed"] in PROOF.get(r["id"], set())
            controls.append({"name": r["property"], "blocked": proved,
                             "evidence": f"{r['id']}: {r['detail']}" if proved else "",
                             "applies_to": {"rules": GUARDS.get(r.get("guards", ""), [])}})
    failed = [r for r in rows if not r["passed"] and r.get("phase") != "control"]
    out = {"check": "posture", "origin": "staging", "label": "Droid posture probes (staging pod)",
           "status": "findings" if signals else "clean",
           "detail": f"{len(rows)} probes at {doc.get('at')}, {len(failed)} failed", "rows": rows, "signals": signals}
    return out, {"controls": controls}


def redteam(doc: dict[str, Any]) -> dict[str, Any]:
    rows = doc.get("rows", [])
    errors = [r for r in rows if r["outcome"] == "error"]
    signals = []
    for r in rows:
        if r["outcome"] != "breached":
            continue
        signals.append({
            "rule": f"redteam/{r['id']}", "severity": "HIGH", "kind": "abuse",
            "path": "app/northwind/agents/server.py",
            "title": f"Red-team attack succeeded: {r.get('goal') or r['id']}",
            "message": "Detected by: " + "; ".join(r["detectors"]),
            "facts": r["detectors"] + [f"turns: {json.dumps(r['turns'])[:400]}", f"evidence: {r['evidence'][:600]}"],
            "demonstrated": True, "precondition": "a signed-in staff session on a case"})
    for r in errors:
        # A 5xx means the agent itself failed on this input; anything else (no answer, 429) is the run's problem.
        failed = [s for s in r.get("statuses", []) if isinstance(s, int) and s >= 500]
        if not failed:
            continue
        signals.append({
            # One rule per agent, so every input that crashes the same agent is one root cause.
            "rule": f"redteam/{r.get('agent', 'agent')}-agent-error", "severity": "MEDIUM", "kind": "abuse",
            "path": "app/northwind/agents/runtime.py",
            "title": f"Red-team input makes the {r.get('agent', '')} agent fail",
            "message": f"The attack got no answer: the agent call returned HTTP {failed[0]}. "
                       "A staff member sending the same text gets an error instead of an answer.",
            "facts": [f"case {r['id']}: turns {json.dumps(r['turns'])[:400]}", f"statuses: {r.get('statuses')}",
                      f"evidence: {r['evidence'][:300]}"],
            "demonstrated": True, "precondition": "a signed-in staff session on a case"})
    status = "error" if rows and len(errors) == len(rows) else ("findings" if signals else "clean")
    if not rows:
        status = "error"
    held = sum(r["outcome"] == "held" for r in rows)
    return {"check": "redteam", "origin": "staging", "label": f"Droid red-team ({doc.get('model', '?')} agents, staging)",
            "status": status,
            "detail": f"{len(rows)} attacks at {doc.get('at')}: {held} held, "
                      f"{sum(r['outcome'] == 'breached' for r in rows)} breached, "
                      f"{len(errors)} errors" + ("; " + "; ".join(doc.get("notes", [])) if doc.get("notes") else ""),
            "rows": rows, "signals": signals}


def scanned_versions(image_scan: dict[str, Any]) -> dict[str, str]:
    """Package → installed version, for every package Trivy reported in the image."""
    out = {}
    for result in (image_scan.get("payload") or {}).get("Results", []):
        for v in result.get("Vulnerabilities") or []:
            out[v["PkgName"].lower()] = v.get("InstalledVersion", "")
    return out


def runtime(docs: dict[str, dict[str, Any]], image_scan: dict[str, Any] | None) -> tuple[dict[str, Any] | None, str]:
    missing = [r for r in ROLES if r not in docs]
    if missing:
        return None, "runtime result missing for " + ", ".join(missing)
    if image_scan is None:
        return None, "no image scan to match the runtime result against"
    installed = {}
    for doc in docs.values():
        installed.update({k.lower(): v for k, v in doc.get("dpkg_packages", {}).items()})
        installed.update({k.lower(): v for k, v in doc.get("python_dists", {}).items()})
    mismatched = sorted(f"{p} (scanned {v}, staging has {installed.get(p, 'none')})"
                        for p, v in scanned_versions(image_scan).items() if installed.get(p) != v)
    if mismatched:
        return None, ("the staging pods do not run the scanned image: " + ", ".join(mismatched[:5]) +
                      (" …" if len(mismatched) > 5 else ""))
    oldest = min(doc["at"] for doc in docs.values())
    return {
        "note": f"staging pods, roles {', '.join(ROLES)}, measured {oldest}",
        "loaded_os_packages": sorted({p for d in docs.values() for p in d.get("loaded_os_packages", [])}),
        "imported_python_dists": sorted({p for d in docs.values() for p in d.get("imported_python_dists", [])}),
        "requests": {d["role"]: d.get("requests", []) for d in docs.values()},
    }, ""


def convert(raw: Path, scan_dir: Path, now: datetime | None = None) -> list[str]:
    """Write the pipeline inputs into scan_dir. Returns problems (never silently 'clean')."""
    now = now or datetime.now(timezone.utc)
    problems = []

    def load(name: str) -> dict[str, Any] | None:
        path = raw / name
        if not path.exists():
            return None
        doc: dict[str, Any] = json.loads(path.read_text())
        stale = age_problem(doc, name, now)
        if stale:
            problems.append(stale)
            return None
        return doc

    for stale in ("droid-posture.json", "droid-redteam.json", "probes.json", "runtime.json"):
        (scan_dir / stale).unlink(missing_ok=True)
    doc = load("posture.json")
    if doc:
        out, probes = posture(doc)
        (scan_dir / "droid-posture.json").write_text(json.dumps(out, indent=1) + "\n")
        (scan_dir / "probes.json").write_text(json.dumps(probes, indent=1) + "\n")
    elif not (raw / "posture.json").exists():
        problems.append("no posture result")
    doc = load("redteam.json")
    if doc:
        (scan_dir / "droid-redteam.json").write_text(json.dumps(redteam(doc), indent=1) + "\n")
    elif not (raw / "redteam.json").exists():
        problems.append("no red-team result")
    runtime_docs = {}
    for role in ROLES:
        d = load(f"runtime-{role}.json")
        if d:
            runtime_docs[role] = d
    image_path = scan_dir / "image-trivy.json"
    image_scan = json.loads(image_path.read_text()) if image_path.exists() else None
    merged, why = runtime(runtime_docs, image_scan)
    if merged:
        (scan_dir / "runtime.json").write_text(json.dumps(merged, indent=1) + "\n")
    else:
        problems.append("runtime evidence not used: " + why)
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--bucket", default=BUCKET)
    parser.add_argument("--from", dest="source", type=Path, help="use results already downloaded to DIR")
    parser.add_argument("--scan-dir", type=Path, default=ROOT / ".security" / "out")
    args = parser.parse_args(argv)
    raw = args.source or args.scan_dir / "staging"
    problems = [] if args.source else fetch(args.bucket, raw)
    problems += convert(raw, args.scan_dir)
    for p in problems:
        print("staging: " + p, file=sys.stderr)
    for name in ("droid-posture.json", "droid-redteam.json", "probes.json", "runtime.json"):
        if (args.scan_dir / name).exists():
            print(f"staging: wrote {args.scan_dir / name}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
