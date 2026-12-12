"""What Droid may do with a fix on its own, under security/policy/autonomy.json.

    python -m security.autonomy --base REF --tier "fix soon" --gates gates.json \
        --review review.md [--branch fix/...] [--json out.json]

Answers L2 (Droid approves and merges; people are notified) only when every
condition holds: the change touches no protected path, it is one allowlisted
change class, the root cause is no worse than l2_max_tier, the verifier said
VERIFIED, the independent review said APPROVE, and the branch is a fix/ branch.
Anything else is L1: a code owner approves the merge. The policy's max_level
caps the answer, so setting it to L1 or L0 turns autonomy down without a code
change. A missing or unreadable input is never permission.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
POLICY = ROOT / "security" / "policy" / "autonomy.json"
TIER_ORDER = ["backlog", "fix soon", "fix now"]
PIN = re.compile(r"^([A-Za-z0-9_.\-]+)==(\d+)\.(\d+)(?:\.[^\s;#]*)?\s*$")
DIGEST_LINE = re.compile(r"@sha256:[0-9a-f]{64}")
REVIEW = re.compile(r"^\s*REVIEW:\s*(APPROVE|REQUEST CHANGES)\s*$", re.M)


def matches(path: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatch(path, p) or path == p for p in patterns)


def diff_lines(root: Path, base: str, path: str) -> tuple[list[str], list[str]]:
    out = subprocess.run(["git", "diff", "--unified=0", base, "--", path], cwd=root, capture_output=True,
                         text=True, check=True).stdout
    removed = [l[1:] for l in out.splitlines() if l.startswith("-") and not l.startswith("---")]
    added = [l[1:] for l in out.splitlines() if l.startswith("+") and not l.startswith("+++")]
    return removed, added


def class_problem(name: str, removed: list[str], added: list[str]) -> str:
    """Why the diff is not really this change class, or "" when it is."""
    if name == "dependency-patch":
        def parse(lines: list[str]) -> tuple[dict[str, tuple[str, str]] | None, str]:
            out: dict[str, tuple[str, str]] = {}
            for line in lines:
                if not line.strip() or line.lstrip().startswith("#"):
                    continue
                m = PIN.match(line.strip())
                if not m:
                    return None, line
                out[m.group(1).lower()] = (m.group(2), m.group(3))
            return out, ""
        old, bad = parse(removed)
        new, bad2 = parse(added)
        if old is None or new is None:
            return f"not a plain pin: {(bad or bad2).strip()[:80]}"
        if set(old) != set(new):
            return "adds or removes a dependency: " + ", ".join(sorted(set(old) ^ set(new)))
        moved = [n for n in new if new[n] != old[n]]
        if moved:
            return "changes a major or minor version: " + ", ".join(moved)
        return ""
    if name == "base-image-refresh":
        if len(removed) != len(added) or not added:
            return "changes more than the base image digest"
        for before, after in zip(removed, added):
            if DIGEST_LINE.sub("@sha256:X", before) != DIGEST_LINE.sub("@sha256:X", after) or not DIGEST_LINE.search(after):
                return "changes more than the base image digest"
        return ""
    return f"unknown change class {name}"


def review_verdict(text: str) -> str:
    found = REVIEW.findall(text or "")
    return found[-1] if len(found) == 1 else ""


def decide(changes: dict[str, tuple[list[str], list[str]]], tier: str, gates: dict[str, Any] | None, review: str,
           branch: str, policy: dict[str, Any]) -> dict[str, Any]:
    """changes: path -> (removed lines, added lines)."""
    reasons, change_class = [], ""
    protected = sorted(p for p in changes if matches(p, policy["protected_paths"]))
    if protected:
        reasons.append("touches protected paths: " + ", ".join(protected))
    classes = {name: c for name, c in policy["l2_change_classes"].items()
               if changes and all(matches(p, c["paths"]) for p in changes)}
    if not changes:
        reasons.append("no change")
    elif not classes:
        reasons.append("not an allowlisted change class (" + ", ".join(policy["l2_change_classes"]) + ")")
    else:
        change_class = next(iter(classes))
        for path, (removed, added) in changes.items():
            problem = class_problem(change_class, removed, added)
            if problem:
                reasons.append(f"{path} is not a {change_class}: {problem}")
    if tier not in TIER_ORDER:
        reasons.append(f"unknown risk tier {tier!r}")
    elif TIER_ORDER.index(tier) > TIER_ORDER.index(policy["l2_max_tier"]):
        reasons.append(f"risk tier {tier} is above {policy['l2_max_tier']}")
    if not gates or not gates.get("verified"):
        reasons.append("verify-fix did not report VERIFIED" + (f" ({gates.get('verdict')})" if gates else ""))
    if review != "APPROVE":
        reasons.append("the independent review did not approve" + (f" ({review})" if review else
                                                                     " (no single REVIEW line)"))
    if not branch.startswith("fix/"):
        reasons.append(f"branch {branch!r} is not a fix/ branch")
    allowed = "L2" if not reasons else "L1"
    if policy.get("max_level", "L1") < allowed:
        reasons.append(f"policy caps autonomy at {policy['max_level']}")
        allowed = policy["max_level"]
    return {"level": allowed, "auto_merge": allowed == "L2", "change_class": change_class,
            "reasons": reasons or [f"{change_class}, {tier}, VERIFIED and approved: within L2"],
            "means": policy["levels"][allowed]}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--base", required=True)
    parser.add_argument("--tier", required=True)
    parser.add_argument("--gates", type=Path, help="security.verify_fix --json output")
    parser.add_argument("--review", type=Path, help="the verify droid's answer")
    parser.add_argument("--branch", default="")
    parser.add_argument("--json", type=Path)
    args = parser.parse_args(argv)
    root = args.root.resolve()
    policy = json.loads(POLICY.read_text())
    names = subprocess.run(["git", "diff", "--name-only", args.base], cwd=root, capture_output=True, text=True,
                           check=True).stdout.split()
    changes = {p: diff_lines(root, args.base, p) for p in names}
    try:
        gates = json.loads(args.gates.read_text()) if args.gates else None
    except (OSError, ValueError):
        gates = None
    try:
        review = review_verdict(args.review.read_text()) if args.review else ""
    except OSError:
        review = ""
    branch = args.branch or subprocess.run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=root,
                                           capture_output=True, text=True).stdout.strip()
    result = decide(changes, args.tier, gates, review, branch, policy)
    if args.json:
        args.json.write_text(json.dumps(result, indent=1) + "\n")
    print(f"autonomy: {result['level']} ({result['means']})")
    for r in result["reasons"]:
        print("  - " + r)
    return 0


if __name__ == "__main__":
    sys.exit(main())
