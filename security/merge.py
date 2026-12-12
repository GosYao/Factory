"""Merge an L2 fix pull request once everything the main ruleset requires has passed.

    python -m security.merge --pr URL --head SHA [--branch main] [--timeout 1800]

The security GitHub App may bypass the ruleset for pull requests, which is what
lets it merge without a person's approval. Everything else in the ruleset is
enforced here instead: every required status check (read from the ruleset, so
the two cannot drift) must have run and passed, a skipped check counts as
passed as it does for GitHub, and the pull request head must still be the
commit that autonomy.py judged. Anything else leaves the pull request for a
code owner. Uses the gh CLI with GH_TOKEN.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from typing import Any

PASS, PENDING, FAIL = "pass", "pending", "fail"


def gh(*args: str) -> str:
    done = subprocess.run(["gh", *args], capture_output=True, text=True)
    # gh pr checks exits non-zero while checks are pending or failing but still prints the JSON.
    if done.returncode and not done.stdout.strip():
        raise RuntimeError(f"gh {' '.join(args[:3])}: {done.stderr.strip()[:300]}")
    return done.stdout


def required_checks(rules: list[dict[str, Any]]) -> list[str]:
    return sorted({c["context"] for r in rules if r.get("type") == "required_status_checks"
                   for c in (r.get("parameters") or {}).get("required_status_checks", [])})


def decide(required: list[str], checks: list[dict[str, Any]]) -> tuple[str, str]:
    if not required:
        return FAIL, "the ruleset requires no status checks, so there is nothing to merge on"
    buckets: dict[str, set[str]] = {}
    for c in checks:
        buckets.setdefault(c["name"], set()).add(c["bucket"])
    failed = [n for n in required if buckets.get(n, set()) & {"fail", "cancel"}]
    if failed:
        return FAIL, "required checks failed: " + ", ".join(failed)
    waiting = [n for n in required if not buckets.get(n) or "pending" in buckets[n]]
    if waiting:
        return PENDING, "waiting for: " + ", ".join(waiting)
    return PASS, f"all {len(required)} required checks passed"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--pr", required=True)
    parser.add_argument("--head", required=True, help="the commit autonomy.py judged")
    parser.add_argument("--repo", default="")
    parser.add_argument("--branch", default="main")
    parser.add_argument("--timeout", type=int, default=1800)
    parser.add_argument("--interval", type=int, default=30)
    args = parser.parse_args(argv)
    repo = args.repo or json.loads(gh("repo", "view", "--json", "nameWithOwner"))["nameWithOwner"]
    required = required_checks(json.loads(gh("api", f"repos/{repo}/rules/branches/{args.branch}")))
    deadline = time.monotonic() + args.timeout
    while True:
        pr = json.loads(gh("pr", "view", args.pr, "--json", "headRefOid,state,baseRefName"))
        if pr["state"] != "OPEN" or pr["headRefOid"] != args.head or pr["baseRefName"] != args.branch:
            print(f"merge: not merging: the pull request is {pr['state']}, head {pr['headRefOid'][:12]}, "
                  f"base {pr['baseRefName']}; autonomy judged {args.head[:12]} for {args.branch}")
            return 1
        state, reason = decide(required, json.loads(gh("pr", "checks", args.pr, "--json", "name,bucket")))
        print(f"merge: {reason}", flush=True)
        if state == FAIL:
            return 1
        if state == PASS:
            break
        if time.monotonic() > deadline:
            print(f"merge: not merging: checks did not finish within {args.timeout} s")
            return 1
        time.sleep(args.interval)
    gh("pr", "merge", args.pr, "--squash", "--admin", "--match-head-commit", args.head, "--delete-branch")
    print(f"merge: merged {args.pr} at {args.head[:12]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
