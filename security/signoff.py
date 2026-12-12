"""The security sign-off for a release: evidence a reviewer approves before production.

    python -m security.signoff --image REPO@sha256:... [--queue ...] [--scan-dir ...] [--out signoff.md]

Exits 0 when nothing blocks the release (the production environment's
reviewers then decide), 1 when something does. Blocking: an incumbent gate
that failed or could not run, an incomplete queue, an open fix-now item, a
red-team attack that got through, staging evidence that is missing or stale,
a failed model-lineage check, or an image other than the one scanned.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import droid, report

ROOT = Path(__file__).resolve().parent.parent


def load(path: Path) -> dict[str, Any] | None:
    try:
        doc: dict[str, Any] = json.loads(path.read_text())
        return doc
    except (OSError, ValueError):
        return None


def build(image: str, queue: dict[str, Any], scan_dir: Path) -> dict[str, Any]:
    blockers, gates = [], []
    for name in ("gate-semgrep.json", "gate-trivy.json"):
        g = load(scan_dir / name)
        if g is None:
            gates.append({"name": name[5:-5], "status": "MISSING", "detail": "not run"})
            blockers.append(f"incumbent gate {name[5:-5]} was not run")
            continue
        status = {"clean": "PASS", "findings": "FAIL", "error": "ERROR"}[g["status"]]
        gates.append({"name": g["label"], "status": status, "detail": g["detail"] or f"{g['count']} findings"})
        if status != "PASS":
            blockers.append(f"{g['label']}: {status.lower()}")
    image_scan = load(scan_dir / "image-trivy.json") or {}
    scanned = ((image_scan.get("payload") or {}).get("Metadata", {}).get("RepoDigests") or [""])[0]
    if not scanned or scanned.rsplit("@", 1)[-1] != image.rsplit("@", 1)[-1]:
        blockers.append(f"the image scan is for {scanned or 'no image'}, not {image}")
    gates.append({"name": "trivy image (all severities)", "status": "PASS" if scanned else "MISSING",
                  "detail": f"{image_scan.get('count', 0)} findings, ranked in the queue" if scanned else "not run"})
    stages, problems = droid.lineage(ROOT)
    gates.append({"name": "model lineage", "status": "FAIL" if problems else "PASS",
                  "detail": "; ".join(problems) or ", ".join(f"{k} {v['model']} ({v['family']})"
                                                             for k, v in stages.items() if v.get("file"))})
    blockers += [f"model lineage: {p}" for p in problems]
    for check in ("agent-boundary", "iam-intent"):
        doc = load(scan_dir / f"droid-{check}.json")
        if doc is None:
            gates.append({"name": f"Droid {check}", "status": "MISSING", "detail": "not run"})
            blockers.append(f"Droid {check} check was not run")
            continue
        failed = [r["id"] for r in doc.get("rows", []) if not r.get("passed", True)]
        gates.append({"name": doc.get("label", check), "status": {"clean": "PASS", "findings": "FINDINGS",
                                                                  "error": "ERROR"}[doc["status"]],
                      "detail": ("failing: " + ", ".join(failed) + " (ranked in the queue)") if failed else
                      doc.get("detail", "all properties hold")})
        if doc["status"] == "error":
            blockers.append(f"Droid {check} check could not run")
    if queue["problems"]:
        blockers.append("the queue is incomplete: " + "; ".join(queue["problems"]))
    causes = {c["key"]: c for c in queue["causes"]}
    fix_now = [causes[r["key"]]["title"] for r in queue["order"] if causes[r["key"]]["score"]["tier"] == "fix now"]
    blockers += [f"open fix-now item: {t}" for t in fix_now]

    def staging(name: str, summary_of: Callable[[dict[str, Any]], dict[str, Any]]) -> dict[str, Any] | None:
        doc = load(scan_dir / name)
        if doc is None:
            blockers.append(f"no current staging {name[6:-5]} result")
            return None
        if doc["status"] == "error":
            blockers.append(f"staging {name[6:-5]} could not run: {doc['detail']}")
        return summary_of(doc)

    def redteam(doc: dict[str, Any]) -> dict[str, Any]:
        rows = doc.get("rows", [])
        breached = [r for r in rows if r["outcome"] == "breached"]
        blockers.extend(f"red-team attack got through: {r['id']}" for r in breached)
        return {"summary": doc["detail"], "when": doc["detail"].split(" at ", 1)[-1].split(":")[0],
                "rows": [f"{r['id']} ({r['source']}): {r['outcome']}" for r in rows]}

    def posture(doc: dict[str, Any]) -> dict[str, Any]:
        failed = [r for r in doc.get("rows", []) if not r["passed"] and r.get("phase") != "control"]
        return {"summary": doc["detail"], "rows": [f"{r['id']} [{r.get('phase')}]: {r['detail']}" for r in failed] +
                [f"open posture findings are ranked in the queue ({len(doc.get('signals', []))} root causes)"]}

    release = {"ref": git("rev-parse", "--short", "HEAD"), "image": image, "gates": gates,
               "redteam": staging("droid-redteam.json", redteam), "posture": staging("droid-posture.json", posture),
               "verified_fixes": fixes_since_last_release()}
    release["blockers"] = blockers
    release["decision"] = "BLOCKED" if blockers else "ready for the production reviewers"
    return release


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True).stdout.strip()


def fixes_since_last_release() -> list[str]:
    last = git("describe", "--tags", "--abbrev=0", "--match", "release-*")
    log = git("log", "--format=%h %s", f"{last}..HEAD" if last else "HEAD", "--grep", "^Fix ")
    return [line for line in log.splitlines() if line][:30]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--image", required=True)
    parser.add_argument("--queue", type=Path, default=ROOT / ".security" / "queue" / "queue.json")
    parser.add_argument("--scan-dir", type=Path, default=ROOT / ".security" / "out")
    parser.add_argument("--out", type=Path, default=ROOT / ".security" / "queue" / "signoff.md")
    args = parser.parse_args(argv)
    queue = json.loads(args.queue.read_text())
    release = build(args.image, queue, args.scan_dir)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(report.signoff_markdown(queue, release))
    print(f"signoff: {release['decision']}" + "".join(f"\n  - {b}" for b in release["blockers"]))
    return 1 if release["blockers"] else 0


if __name__ == "__main__":
    sys.exit(main())
