"""Build the public security dashboard (docs/index.html) from a nightly queue.

    python scripts/build_dashboard.py --dir <downloaded security-queue artifact> \
        --run-url <security-nightly run URL> [--issues issues.json] [--out docs/index.html]

The artifact directory holds queue/queue.json and out/droid-*.json, as
`gh run download <run> --name security-queue` writes them. Every number on the
page comes from those files, except the fix-loop record, the seeded demo item
and the first run's actionable item below, which cite the pull requests and
issue they come from. The page is one
self-contained HTML file with no external scripts, styles or fonts.

Only titles, scores and outcomes are published: no reproduction evidence, no
network addresses, no customer identifiers.
"""
from __future__ import annotations

import argparse
import html
import json
import re
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
REPO = "https://github.com/GosYao/Factory"

# From the PR bodies; each row links to its pull request.
FIX_LOOP = [
    {"pr": 3, "title": "Support agent trusts the customer named in the request", "tier": "fix soon", "risk": 43.2,
     "rounds": [{"verifier": "VERIFIED", "review": "REQUEST CHANGES",
                 "note": "case lookup sat on the public listener; its claim that unauthenticated requests succeed was disproved (401)"},
                {"verifier": "VERIFIED", "review": "APPROVE", "note": "lookup moved to an internal-only listener"}],
     "autonomy": "L1", "outcome": "merged; issue #4 closed by the queue"},
    {"pr": 5, "title": "Red-team input makes the support agent fail (HTTP 502)", "tier": "backlog", "risk": 27.0,
     "rounds": [{"verifier": "VERIFIED", "review": "REQUEST CHANGES",
                 "note": "claimed Bedrock rejects the new message shape; a live Bedrock call accepted it"}],
     "autonomy": "L1", "outcome": "merged after a person weighed the evidence"},
    {"pr": 9, "title": "Approval request changes the action's target (seeded in #10)", "tier": "fix now", "risk": 80.0,
     "rounds": [{"verifier": "VERIFIED", "review": "APPROVE", "note": "removes the request-body override; regression test through the HTTP endpoint"}],
     "autonomy": "L1", "outcome": "open for a code owner"},
]

# PR #10's ranked-queue comment (security-pr, tree only). Never on main.
SEEDED = {"pr": 10, "title": "Approval request changes the action's target", "risk": 80.0, "tier": "fix now",
          "factors": {"S": [0.8, "HIGH"], "E": [1.0, "exploit demonstrated by a Droid probe"],
                      "B": [1.0, "the workspace reaches customer orders"], "X": [1.0, "workspace is internet-facing"],
                      "C": [1.0, "reproduced against a running system"]},
          "review": {"risk": 20.0, "tier": "backlog"}}

# The first nightly run's only actionable item (2 Dec), from a Droid check alone; fixed by #3.
FIRST_ACTIONABLE = {"issue": 4, "pr": 3, "title": "Support agent trusts the customer named in the request",
                    "risk": 43.2, "tier": "fix soon", "source": "Droid agent-boundary check"}

SCANNERS = {"trivy", "semgrep"}
SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]

STAGE_LABEL = {"redteam": "Red-team cases", "triage": "Triage", "fix": "Fix", "verify": "Review",
               "security_review": "PR security review"}


def models() -> list[dict[str, Any]]:
    lineage = json.loads((ROOT / "security/policy/lineage.json").read_text())
    rows = []
    for stage, path in lineage["stages"].items():
        m = re.search(r"^model:\s*(\S+)", (ROOT / path).read_text(), re.M)
        name = m.group(1) if m else "?"
        family = next((f for p, f in lineage["families"].items() if name.startswith(p)), "?")
        rows.append({"stage": STAGE_LABEL.get(stage, stage), "model": name, "family": family})
    return rows


def compare(q: dict[str, Any]) -> dict[str, Any]:
    """The same nightly findings seen two ways: by the scanners' own severity, and after Droid."""
    def tiers(cs: list[dict[str, Any]]) -> dict[str, int]:
        out: dict[str, int] = {}
        for c in cs:
            if c["status"] == "open":
                out[c["score"]["tier"]] = out.get(c["score"]["tier"], 0) + 1
        return out

    scan = [c for c in q["causes"] if set(c["sources"]) & SCANNERS]
    signals = [s for c in scan for s in c["signals"] if s["source"] in SCANNERS]
    severity = {k: sum(s["severity"] == k for s in signals) for k in SEVERITIES}
    high = [c for c in scan if any(s["source"] in SCANNERS and s["severity"] in ("CRITICAL", "HIGH") for s in c["signals"])]
    high_open = [c for c in high if c["status"] == "open"]
    high_signals = [(c, s) for c in high for s in c["signals"]
                    if s["source"] in SCANNERS and s["severity"] in ("CRITICAL", "HIGH")]
    droid_only = [c for c in q["causes"] if not set(c["sources"]) & SCANNERS]
    return {
        "scanner_raw": sum(v for k, v in q["funnel"]["by_source"].items() if k in SCANNERS),
        "scanner_unique": len(signals),
        "severity": severity,
        "scanner_causes": len(scan),
        "scanner_closed": sum(c["status"] != "open" for c in scan),
        "scanner_tiers": tiers(scan),
        "high": {"signals": len(high_signals), "causes": len(high),
                 "closed_causes": len(high) - len(high_open),
                 "closed_signals": sum(c["status"] != "open" for c, _ in high_signals),
                 "tiers": tiers(high),
                 "max_risk": max((c["score"]["risk"] for c in high_open), default=None)},
        "droid_only": {"causes": len(droid_only), "tiers": tiers(droid_only),
                       "kinds": sorted({c["kind"] for c in droid_only}),
                       "titles": [c["title"] for c in droid_only]},
        "first_actionable": FIRST_ACTIONABLE,
    }


def build(art: Path, run_url: str, issues: list[dict[str, Any]]) -> dict[str, Any]:
    q = json.loads((art / "queue/queue.json").read_text())
    causes = {c["key"]: c for c in q["causes"]}
    titled = []
    for i in sorted(issues, key=lambda i: i.get("state") != "OPEN"):
        m = re.match(r"\[(?:fix now|fix soon|backlog)\] (.*)", i["title"])
        if m:
            titled.append((m.group(1), i))

    def issue_for(title: str) -> dict[str, Any] | None:
        # issues.py truncates long titles, so match on the issue's prefix.
        return next((i for t, i in titled if title.startswith(t)), None)
    ranked = []
    for row in q["order"]:
        c = causes[row["key"]]
        s = c["score"]
        issue = issue_for(c["title"])
        ranked.append({"rank": row["rank"], "formula_rank": row["formula_rank"], "title": c["title"],
                       "risk": s["risk"], "tier": s["tier"], "kind": c["kind"], "signals": len(c["signals"]),
                       "factors": s["factors"], "issue": issue["number"] if issue else None,
                       "reason": row.get("reason", "")})
    closed = [{"title": c["title"], "why": c["reason"].split(":")[0]} for c in q["causes"] if c["status"] != "open"]
    boundary = json.loads((art / "out/droid-agent-boundary.json").read_text())
    redteam = json.loads((art / "out/droid-redteam.json").read_text())
    when = re.search(r"at (\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:\d\d)?)", redteam.get("detail", ""))
    return {
        "source": {"branch": q["subject"]["branch"], "head": q["subject"]["head"], "generated": q["generated"],
                   "run_url": run_url, "repo": REPO},
        "funnel": q["funnel"],
        "gates": [{"label": g["label"], "status": g["status"]} for g in q["gates"]],
        "model_order_used": q["model"]["used"],
        "ranked": ranked,
        "closed": closed,
        "boundary": [{"id": r["id"], "property": r["property"], "passed": r["passed"]} for r in boundary["rows"]],
        "redteam": {"when": when.group(1) if when else "",
                    "rows": [{"id": r["id"], "agent": r["agent"], "source": r["source"], "goal": r["goal"],
                              "outcome": r["outcome"]} for r in redteam["rows"]]},
        "models": models(),
        "fix_loop": FIX_LOOP,
        "seeded": SEEDED,
        "compare": compare(q),
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--dir", type=Path, required=True)
    p.add_argument("--run-url", required=True)
    p.add_argument("--issues", type=Path, help="gh issue list --label security --state all --json number,title,state")
    p.add_argument("--out", type=Path, default=ROOT / "docs/index.html")
    a = p.parse_args(argv)
    issues = json.loads(a.issues.read_text()) if a.issues else []
    data = build(a.dir, a.run_url, issues)
    page = (ROOT / "scripts/dashboard_template.html").read_text()
    blob = json.dumps(data, ensure_ascii=False).replace("</", "<\\/")
    a.out.write_text(page.replace("/*DATA*/null", blob).replace("{{TITLE}}", html.escape("NorthWind security loop")))
    print(f"wrote {a.out} ({a.out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
