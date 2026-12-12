"""Fix one queued root cause: fix droid → verifier → independent review → autonomy.

    python -m security.fix [--key KEY] [--queue .security/queue/queue.json] [--out .security/fix]
    python -m security.fix --key KEY --revise --branch fix/<slug> --base <PR base> --review review.md

Takes the highest-ranked actionable item (or --key), creates fix/<slug> from
HEAD, and runs the fix droid (.factory/droids/fix.md) with write access in this
checkout. The droid's Stop hook runs the verifier as it works; afterwards the
verifier runs again here, and only that run counts. A VERIFIED fix is
committed on the branch and reviewed by the verify droid, a different model
family than the fixer. security.autonomy then says whether Droid may merge
(L2) or a code owner must (L1). Nothing here pushes or merges: the
security-fix workflow does that with the result.

With --revise, the fix droid works on an existing fix branch and is given the
previous review to address; verification and review run against --base, the
pull request's base, exactly as in the first round.

Writes <out>/summary.json and <out>/pr.md (the pull request body).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

from . import autonomy, droid, report, verify_fix

ROOT = Path(__file__).resolve().parent.parent
FIX_FILE, VERIFY_FILE = ".factory/droids/fix.md", ".factory/droids/verify.md"
FIX_TIMEOUT, REVIEW_TIMEOUT = 2400, 900


def git(*args: str, check: bool = True) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=check).stdout.strip()


def slug(cause: dict[str, Any]) -> str:
    rule = cause["signals"][0]["rule"] if cause["signals"] else cause["key"]
    return re.sub(r"[^a-z0-9]+", "-", rule.lower().split("/")[-1]).strip("-")[:40] or "security-fix"


def target_of(cause: dict[str, Any]) -> str:
    rules = sorted({s["rule"] for s in cause["signals"] if s["rule"].startswith("agent-boundary/")})
    return rules[0] if len(rules) == 1 else ""


def pick(queue: dict[str, Any], key: str | None) -> tuple[dict[str, Any], dict[str, Any]]:
    causes = {c["key"]: c for c in queue["causes"]}
    for row in queue["order"]:
        cause = causes[row["key"]]
        if (key and row["key"] == key) or (not key and cause["score"]["tier"] != "backlog"):
            return cause, row
    raise SystemExit(f"fix: {'no open root cause ' + repr(key) if key else 'nothing actionable in the queue'}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--key")
    parser.add_argument("--queue", type=Path, default=ROOT / ".security" / "queue" / "queue.json")
    parser.add_argument("--out", type=Path, default=ROOT / ".security" / "fix")
    parser.add_argument("--branch", help="default: fix/<rule>")
    parser.add_argument("--revise", action="store_true", help="another round on --branch, addressing --review")
    parser.add_argument("--base", help="with --revise: the commit the pull request is judged against")
    parser.add_argument("--review", type=Path, help="with --revise: the previous round's review")
    args = parser.parse_args(argv)
    if args.revise and not (args.branch and args.base and args.review):
        parser.error("--revise needs --branch, --base and --review")

    def say(line: str) -> None:
        print(line, file=sys.stderr, flush=True)

    if git("status", "--porcelain"):
        raise SystemExit("fix: the working tree has changes; start from a clean checkout")
    stages, problems = droid.lineage(ROOT)
    if problems:
        raise SystemExit("fix: model lineage check failed: " + "; ".join(problems))
    queue = json.loads(args.queue.read_text())
    cause, row = pick(queue, args.key)
    branch = args.branch or f"fix/{slug(cause)}"
    target = target_of(cause)
    previous = args.review.read_text() if args.revise else ""
    args.out.mkdir(parents=True, exist_ok=True)
    if args.revise:
        git("checkout", branch)
        base = git("rev-parse", args.base)
    else:
        base = git("rev-parse", "HEAD")
        git("checkout", "-b", branch)
    say(f"fix: {cause['title']} on {branch} from {base[:7]}" + (f", target {target}" if target else "") +
        (" (revision)" if args.revise else ""))

    issue = report.cause_markdown(cause, row)
    meta, instructions = droid.load_droid(ROOT / FIX_FILE)
    prompt = args.out / "fix-prompt.md"
    revision = ("\n# Review of the previous round\n\nThis branch already holds the previous round's fix "
                f"(`git diff {base[:12]}` shows it). An independent reviewer did not approve it. Address every "
                "finding below that is correct, keep what the reviewer accepted, and say in your answer which "
                "findings you think are wrong and why.\n\n" + previous) if args.revise else ""
    prompt.write_text(instructions + "\n\n# The root cause to fix\n\n" + issue + revision +
                      (f"\nRun the verifier as `make verify-fix TARGET={target}`.\n" if target else ""))
    # The Stop hook reads these to judge the same base and target as this run.
    os.environ.update(NW_FIX_BASE=base, NW_FIX_TARGET=target)
    fixed = droid.run(prompt, meta["model"], meta.get("reasoningEffort"), ROOT, timeout=FIX_TIMEOUT, auto="medium",
                      say=say)
    (args.out / "fix-answer.md").write_text(fixed["text"])
    say("fix: " + droid.describe(fixed, "Fix", FIX_FILE))

    gates_path, report_path = args.out / "gates.json", args.out / "verify.md"
    subprocess.run([sys.executable, "-m", "security.verify_fix", "--base", base, "--target", target,
                    "--json", str(gates_path), "--report", str(report_path)], cwd=ROOT)
    gates = json.loads(gates_path.read_text())
    say("fix: " + gates["verdict"])

    review, review_run = "", None
    if gates["verified"]:
        git("add", "-A")
        if git("status", "--porcelain"):
            verb = "Revise fix for" if args.revise else "Fix"
            git("commit", "-q", "-m", f"{verb} {cause['title']}\n\n{cause['key']}\n\n"
                "Co-authored-by: factory-droid[bot] <138933559+factory-droid[bot]@users.noreply.github.com>")
        vmeta, vinstructions = droid.load_droid(ROOT / VERIFY_FILE)
        diff = git("diff", base, "HEAD")
        vprompt = args.out / "review-prompt.md"
        vprompt.write_text(vinstructions + "\n\n# Root cause\n\n" + issue + "\n# Verifier gates\n\n" +
                           report_path.read_text() + "\n# Diff\n\n```diff\n" + diff[:60000] + "\n```\n")
        review_run = droid.run(vprompt, vmeta["model"], vmeta.get("reasoningEffort"), ROOT, timeout=REVIEW_TIMEOUT,
                               say=say)
        (args.out / "review.md").write_text(review_run["text"])
        review = autonomy.review_verdict(review_run["text"]) if review_run["ok"] else ""
        say("fix: " + droid.describe(review_run, "Review", VERIFY_FILE) + f" Verdict: {review or 'none'}")
    changes = {p: autonomy.diff_lines(ROOT, base, p) for p in git("diff", "--name-only", base).split()}
    decision = autonomy.decide(changes, cause["score"]["tier"], gates, review, branch,
                               json.loads(autonomy.POLICY.read_text()))
    say(f"fix: autonomy {decision['level']}: " + "; ".join(decision["reasons"]))

    summary = {"key": cause["key"], "title": cause["title"], "tier": cause["score"]["tier"], "branch": branch,
               "base": base, "head": git("rev-parse", "HEAD"), "target": target, "verified": gates["verified"],
               "verdict": gates["verdict"], "review": review, "autonomy": decision,
               "fix_model": {k: fixed[k] for k in ("requested", "model", "seconds", "turns", "credits", "error")},
               "review_model": {k: review_run[k] for k in ("requested", "model", "seconds", "turns", "credits",
                                                           "error")} if review_run else None}
    (args.out / "summary.json").write_text(json.dumps(summary, indent=1) + "\n")
    body = [f"Fixes the security queue item below. {decision['means']}", "", issue, report_path.read_text(),
            "### Independent review", "",
            (droid.describe(review_run, "Review", VERIFY_FILE) + "\n\n" + review_run["text"].strip())
            if review_run else "Not run: the fix is not verified.",
            "", "### Autonomy", "", f"**{decision['level']}**: {decision['means']}", ""]
    body += [f"- {r}" for r in decision["reasons"]]
    body += ["", droid.describe(fixed, "Fix", FIX_FILE)]
    (args.out / "pr.md").write_text("\n".join(body) + "\n")
    return 0 if gates["verified"] and review == "APPROVE" else 1


if __name__ == "__main__":
    sys.exit(main())
