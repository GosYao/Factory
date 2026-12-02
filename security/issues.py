"""Keep one GitHub issue per actionable root cause, in step with the queue.

    python -m security.issues [--queue .security/queue/queue.json] [--dry-run]

Each issue body starts with a hidden marker naming its root-cause key, so
reruns update the same issue instead of opening another. Fix-now and fix-soon
items get issues; backlog items stay in the report. An open issue whose root
cause is no longer actionable is closed with the reason: closed by computed
evidence, accepted by a person, fixed (no longer reported), or moved to the
backlog by its score. Uses the gh CLI with GH_TOKEN.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from . import report

ROOT = Path(__file__).resolve().parent.parent
LABELS = {
    "security": ("b60205", "Security queue item (managed by security/issues.py)"),
    "security:fix-now": ("b60205", "Risk 70+: fix within 2 days"),
    "security:fix-soon": ("d93f0b", "Risk 40-69: fix within 14 days"),
    "security:fix": ("0e8a16", "Ask Droid to open a verified fix PR for this item"),
}
TIER_LABEL = {"fix now": "security:fix-now", "fix soon": "security:fix-soon"}
MARKER = re.compile(r"<!-- northwind-security:(.+?) -->")


def gh(*args: str, input_text: str | None = None) -> str:
    return subprocess.run(["gh", *args], capture_output=True, text=True, check=True, input=input_text).stdout


def plan(queue: dict, existing: list[dict]) -> list[tuple]:
    """[(action, issue number or None, key, title, body, labels, comment)]."""
    causes = {c["key"]: c for c in queue["causes"]}
    rows = {r["key"]: r for r in queue["order"]}
    by_key = {}
    for issue in existing:
        m = MARKER.search(issue.get("body") or "")
        if m:
            by_key.setdefault(m.group(1), issue)
    actions = []
    for key, row in rows.items():
        cause = causes[key]
        tier = cause["score"]["tier"]
        if tier not in TIER_LABEL:
            continue
        title = f"[{tier}] {cause['title']}"[:240]
        body = report.cause_markdown(cause, row) + f"\n_Updated by the security queue at {queue['generated']} " \
               f"for {report.subject(queue)}. Label `security:fix` to have Droid open a verified fix PR._\n"
        labels = ["security", TIER_LABEL[tier]]
        issue = by_key.get(key)
        if issue is None:
            actions.append(("create", None, key, title, body, labels, ""))
        elif issue["title"] != title or (issue.get("body") or "").split("\n_Updated")[0] != body.split("\n_Updated")[0] \
                or TIER_LABEL[tier] not in {l["name"] for l in issue.get("labels", [])}:
            actions.append(("update", issue["number"], key, title, body, labels, ""))
    for key, issue in by_key.items():
        if key in rows and causes[key]["score"]["tier"] in TIER_LABEL:
            continue
        cause = causes.get(key)
        if cause is None:
            why = "no scanner or Droid check reports this root cause any more, so it is treated as fixed"
        elif cause["status"] != "open":
            why = f"closed by evidence: {cause['status']}: {cause['reason']}"
        else:
            why = f"its risk is now {cause['score']['risk']} (backlog); it stays in the queue report"
        actions.append(("close", issue["number"], key, issue["title"], "", [], f"Closed by the security queue: {why}."))
    return actions


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--queue", type=Path, default=ROOT / ".security" / "queue" / "queue.json")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    queue = json.loads(args.queue.read_text())
    if queue["problems"]:
        # An incomplete scan must not close issues for causes it simply did not see.
        print("issues: the queue is incomplete (" + "; ".join(queue["problems"]) + "); not syncing", file=sys.stderr)
        return 2
    if not args.dry_run:
        for name, (color, description) in LABELS.items():
            gh("label", "create", name, "--color", color, "--description", description, "--force")
    existing = json.loads(gh("issue", "list", "--label", "security", "--state", "open", "--limit", "500",
                             "--json", "number,title,body,labels"))
    for action, number, key, title, body, labels, comment in plan(queue, existing):
        print(f"issues: {action} {('#' + str(number)) if number else ''} {title}".replace("  ", " "))
        if args.dry_run:
            continue
        with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False) as fh:
            fh.write(body or comment)
        if action == "create":
            gh("issue", "create", "--title", title, "--body-file", fh.name, *[a for l in labels for a in ("--label", l)])
        elif action == "update":
            stale = [l for l in TIER_LABEL.values() if l not in labels]
            gh("issue", "edit", str(number), "--title", title, "--body-file", fh.name,
               *[a for l in labels for a in ("--add-label", l)], *[a for l in stale for a in ("--remove-label", l)])
        else:
            gh("issue", "close", str(number), "--comment", comment)
    return 0


if __name__ == "__main__":
    sys.exit(main())
