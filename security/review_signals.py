"""Factory's Droid security review on a pull request → signals for the queue.

    python -m security.review_signals --repo OWNER/NAME --pr N --head SHA \
        --out .security/out/droid-security-review.json

The ``security-review`` job in security-pr.yml runs Factory's Droid Action,
which reviews the diff (STRIDE, OWASP Top 10, OWASP LLM Top 10) and posts
inline findings with a summary comment. The summary carries every finding as
JSON in a hidden ``droid-review-state:v1`` marker; this module reads that
state, keeps the open security findings, and writes them in the shape of
Droid's own checks with source ``droid-review``.

The findings are a model's claims. They enter the queue like any scanner's
signals, but ``ranking.confidence`` gives them 0.5 until a probe reproduces
them or another source reports the same problem, so the review alone never
puts an item above backlog. Only comments by the Factory app's bot account
count: a comment anyone else posts with the same marker is ignored, and so is
review state for an older head commit. A review that did not run, or that
reported falling back to another model, is "not run", never clean.
"""
from __future__ import annotations

import argparse
import html
import json
import re
import subprocess
from pathlib import Path
from typing import Any

from .droid import load_droid
from .findings import first_sentence

ROOT = Path(__file__).resolve().parent.parent
BOT = "factory-droid[bot]"
SOURCE = "droid-review"
STAGE_FILE = ".factory/droids/security-review.md"
STATE = re.compile(r"<!--\s*droid-review-state:v1\s+(\{.*?\})\s*-->", re.S)
FALLBACK = re.compile(r"\b(?:fell|falls|falling|fall)\s+back\b[^.\n]{0,80}\bmodel\b|\bfallback\s+model\b|\bdefault\s+model\b", re.I)
PRIORITY = {"P0": "CRITICAL", "P1": "HIGH", "P2": "MEDIUM", "P3": "LOW"}


def model() -> str:
    return load_droid(ROOT / STAGE_FILE)[0].get("model", "?")


def state_of(body: str) -> dict[str, Any] | None:
    m = STATE.search(body or "")
    if not m:
        return None
    try:
        state: object = json.loads(m.group(1))
    except ValueError:
        return None
    return state if isinstance(state, dict) else None


def clean(text: str, limit: int) -> str:
    # Model text about attacker-controlled code: one line, no markup, bounded.
    text = html.escape(" ".join(str(text or "").split()), quote=False)
    return text if len(text) <= limit else text[:limit - 1] + "…"


def to_signal(f: dict[str, Any]) -> dict[str, Any]:
    path = str(f.get("path") or "")
    cwe = f.get("cwe") or []
    cwe = [cwe] if isinstance(cwe, str) else [str(c) for c in cwe]
    severity = str(f.get("securitySeverity") or PRIORITY.get(str(f.get("severity", "")).upper(), "UNKNOWN")).upper()
    if "CWE-798" in cwe:
        kind = "secret"
    elif path.endswith((".tf", ".yaml", ".yml")):
        kind = "misconfig"
    else:
        kind = "code"
    return {"rule": cwe[0] if cwe else "security-review", "severity": severity, "kind": kind,
            "title": clean(f.get("title", ""), 140) or "Security review finding", "path": path,
            "line": f.get("line") if isinstance(f.get("line"), int) else None, "cwe": cwe,
            "url": str(f.get("threadUrl") or ""), "message": clean(first_sentence(str(f.get("body", ""))), 400)}


def review(comments: list[dict[str, Any]], head: str, stage_model: str) -> dict[str, Any]:
    """The droid-*.json document for this PR's review, from its issue comments (oldest first)."""
    doc: dict[str, Any] = {"check": "security-review", "origin": "repo", "source": SOURCE,
           "label": f"Droid security review ({stage_model}, this PR's diff; unproven claims)",
           "status": "not run", "detail": "", "signals": []}
    bodies = [c.get("body") or "" for c in comments
              if (c.get("user") or {}).get("login") == BOT and (c.get("user") or {}).get("type") == "Bot"]
    states = [(body, s) for body in bodies if (s := state_of(body))]
    if not states:
        doc["detail"] = f"no review state from {BOT} on this pull request"
        return doc
    body, state = states[-1]
    reviewed = str(state.get("head") or "")
    if not head or not reviewed or not (reviewed.startswith(head) or head.startswith(reviewed)):
        doc["detail"] = f"the latest review is for {reviewed[:12] or 'an unknown commit'}, not {head[:12]}"
        return doc
    if FALLBACK.search(STATE.sub("", body)):
        doc["detail"] = f"the review reports a model fallback, so it is not shown to be {stage_model}; findings not used"
        return doc
    found = [e.get("finding") or {} for e in state.get("findings") or []
             if e.get("state", "open") == "open"]
    found = [f for f in found if f.get("security") is True or f.get("category") == "security"]
    doc["signals"] = [to_signal(f) for f in found]
    doc["status"] = "findings" if found else "clean"
    doc["detail"] = f"{len(found)} open security finding(s) for {head[:12]}"
    return doc


def fetch_comments(repo: str, pr: int) -> list[dict[str, Any]]:
    out = subprocess.run(["gh", "api", "--paginate", f"repos/{repo}/issues/{pr}/comments",
                          "--jq", ".[] | {user: {login: .user.login, type: .user.type}, body: .body}"],
                         capture_output=True, text=True, check=True).stdout
    return [json.loads(line) for line in out.splitlines() if line.strip()]


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--repo", required=True)
    p.add_argument("--pr", type=int, required=True)
    p.add_argument("--head", required=True)
    p.add_argument("--out", type=Path, required=True)
    a = p.parse_args(argv)
    try:
        doc = review(fetch_comments(a.repo, a.pr), a.head, model())
    except (OSError, subprocess.CalledProcessError) as error:
        doc = review([], a.head, model())
        doc["detail"] = f"could not read the pull request's comments: {error}"
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(doc, indent=1) + "\n")
    print(f"{doc['label']}: {doc['status']}, {len(doc['signals'])} signal(s). {doc['detail']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
