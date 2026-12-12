"""Verified-fix gates for security fixes on fix/ branches.

A fix is verified when every gate passes for the working tree, compared with a
base commit (default: where the branch left its upstream, otherwise HEAD):

  no-new-suppression  no new scanner suppression, no change to the checks that
                      judge the fix, no removed test or assertion
  regression-test     a changed app test fails an assertion on the base code and
                      passes now
  tests               the app unit suite passes against the pinned dependencies
  policy-test         the IAM intent tests pass, when infra/ changed
  agent-boundary      no hostile-model scenario that held on the base fails now,
                      and the fix's target scenario (--target) holds
  semgrep, trivy      the incumbent gate scanners report nothing

The security-fix workflow and the pull-request checks run these gates, and
Droid's Stop hook runs them with --stop-hook. A gate that cannot run counts as
failed. VERIFIED is evidence for the reviewer and for security/autonomy.py; it
is not an approval by itself.

    python -m security.verify_fix [--base REF] [--target agent-boundary/<id>] [--report out.md]
    python -m security.verify_fix --red-green
    python -m security.verify_fix --stop-hook < event.json
"""
from __future__ import annotations

import argparse
import collections
import concurrent.futures
import contextlib
import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any, NamedTuple, TypedDict

from . import scanners

ROOT = Path(__file__).resolve().parent.parent
FIX_BRANCH_PREFIX = "fix/"
MAX_BLOCKS = 3
STATE_FILE = "verify-fix-state.json"
TESTS = "app/tests/"


class Gate(NamedTuple):
    name: str
    status: str
    detail: str


class UnitResult(TypedDict):
    ok: bool
    ran: int
    first: str
    summary: str
    problems: list[tuple[str, str, str]]  # (FAIL or ERROR, test id, reason)


class HookState(TypedDict):
    branch: str
    base: str
    fingerprint: str
    state_path: Path
    target: str


Dependencies = tuple[bool, str]
Verifier = Callable[[Path, str, str], list[Gate]]

PASS, FAIL, SKIP, ERROR = "PASS", "FAIL", "SKIP", "ERROR"

SUPPRESSION = re.compile(r"nosemgrep|\bnosem\b|trivy:ignore|#\s*noqa:\s*S\d|#\s*nosec\b")
IGNORE_FILES = (".semgrepignore", ".trivyignore", ".trivyignore.yaml", "trivy.yaml")
# The checks that judge a fix, and the decisions only people make. A fix that
# edits one of these proves nothing.
JUDGES = (".github/", ".factory/", "security/", "Makefile", "AGENTS.md", "infra/terraform/tests/")
TEST_NAME = re.compile(r"^\s*def (test_\w+)", re.M)
ASSERTION = re.compile(r"\bself\.assert\w+\(|^\s*assert\s", re.M)
PIN = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*==\s*([^\s;#]+)")
PROBLEM = re.compile(r"^(FAIL|ERROR): (\S+)[^\n]*\n(?:[^\n]*\n)?-{20,}\n(.*?)(?=^[=-]{20,}$)", re.M | re.S)


def git(root: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=str(root), check=True, capture_output=True, text=True).stdout


def default_base(root: Path) -> str:
    try:
        return git(root, "merge-base", "HEAD", "@{upstream}").strip()
    except subprocess.CalledProcessError:
        return git(root, "rev-parse", "HEAD").strip()


def changed_files(root: Path, base: str) -> dict[str, str]:
    """Paths that differ between base and the working tree: {path: "A", "M" or "D"}."""
    fields = git(root, "diff", "--name-status", "--no-renames", "-z", base).split("\0")
    changes = {path: status[0] for status, path in zip(fields[0::2], fields[1::2])}
    untracked = git(root, "ls-files", "-z", "--others", "--exclude-standard")
    changes.update({path: "A" for path in untracked.split("\0") if path})
    return changes


def base_text(root: Path, base: str, path: str) -> str | None:
    done = subprocess.run(["git", "show", f"{base}:{path}"], cwd=str(root), capture_output=True)
    return done.stdout.decode(errors="replace") if done.returncode == 0 else None


def tree_text(root: Path, path: str) -> str | None:
    try:
        return (Path(root) / path).read_text(errors="replace")
    except OSError:
        return None


def marker_lines(text: str) -> collections.Counter[str]:
    return collections.Counter(line.strip() for line in text.splitlines() if SUPPRESSION.search(line))


def suppression_problems(changes: dict[str, str], before: Callable[[str], str | None],
                         after: Callable[[str], str | None]) -> list[str]:
    problems: list[str] = []
    for path in sorted(changes):
        if path in IGNORE_FILES or path.endswith(".tftest.hcl") or path.startswith(JUDGES):
            problems.append(f"{path} changed: a fix may not change the checks that judge it")
            continue
        old, new = before(path) or "", after(path) or ""
        if not path.endswith(".md"):
            added = marker_lines(new) - marker_lines(old)
            for number, line in enumerate(new.splitlines(), 1):
                line = line.strip()
                # A line counted in added matched SUPPRESSION, so the search finds it.
                if added[line] > 0 and (found := SUPPRESSION.search(line)):
                    added[line] -= 1
                    marker = line[found.start():][:90]
                    problems.append(f'{path}:{number} adds a suppression ("{marker}")')
        if path.startswith(TESTS) and path.endswith(".py") and changes[path] != "A":
            if changes[path] == "D":
                problems.append(f"{path} was deleted")
                continue
            for name in sorted(set(TEST_NAME.findall(old)) - set(TEST_NAME.findall(new))):
                problems.append(f"{path} no longer has {name}")
            fewer = len(ASSERTION.findall(old)), len(ASSERTION.findall(new))
            if fewer[1] < fewer[0]:
                problems.append(f"{path} has fewer assertions ({fewer[0]} before, {fewer[1]} now)")
    return problems


def gate_no_new_suppression(root: Path, base: str, changes: dict[str, str]) -> Gate:
    problems = suppression_problems(changes, lambda p: base_text(root, base, p), lambda p: tree_text(root, p))
    if not problems:
        return Gate("no-new-suppression", PASS, "no new suppression; checks and tests are intact")
    more = f"; and {len(problems) - 6} more" if len(problems) > 6 else ""
    return Gate("no-new-suppression", FAIL, "; ".join(problems[:6]) + more)


def test_python(root: Path) -> str:
    candidate = Path(root) / ".venv" / "bin" / "python"
    return str(candidate) if candidate.exists() else sys.executable


def failure_reason(traceback: str) -> str:
    lines = traceback.rstrip().splitlines()
    frames = [i for i, line in enumerate(lines) if line.startswith("  File ")]
    after = lines[frames[-1] + 1:] if frames else lines
    reason = next((line for line in after if line.strip() and not line.startswith(" ")), "")
    return (reason or (lines[-1] if lines else "")).strip()[:200]


def run_unittest(python: str, tree: Path, pattern: str | None = None, timeout: int = 300) -> UnitResult:
    """The app suite (or one file of it) in tree/app."""
    command = [python, "-W", "ignore", "-m", "unittest", "discover", "-s", "tests", "-t", "."]
    if pattern:
        command += ["-p", pattern]
    try:
        done = subprocess.run(command, cwd=str(Path(tree) / "app"), capture_output=True, text=True, timeout=timeout,
                              env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
    except subprocess.TimeoutExpired:
        return {"ok": False, "ran": 0, "first": "", "problems": [], "summary": f"timed out after {timeout} seconds"}
    output = done.stderr + done.stdout
    ran = re.search(r"^Ran (\d+) tests? in", output, re.M)
    first = re.search(r"^(?:FAIL|ERROR): \S+", output, re.M)
    lines = output.strip().splitlines()
    count = int(ran.group(1)) if ran else 0
    return {"ok": done.returncode == 0 and count > 0, "ran": count, "first": first.group(0) if first else "",
            "summary": lines[-1] if lines else "no output",
            "problems": [(kind, name, failure_reason(body)) for kind, name, body in PROBLEM.findall(output)]}


def assertion_failures(result: UnitResult) -> list[tuple[str, str, str]]:
    """Tests that ran and failed an assertion. An ERROR (import failure, crash) proves nothing."""
    return [p for p in result["problems"] if p[0] == "FAIL"]


def changed_tests(changes: dict[str, str]) -> list[str]:
    return sorted(p for p, s in changes.items() if s in "AM" and fnmatch.fnmatch(p, TESTS + "test_*.py"))


def before_and_after(root: Path, base: str, candidates: list[str],
                     python: str) -> list[tuple[str, UnitResult, UnitResult | None]]:
    results: list[tuple[str, UnitResult, UnitResult | None]] = []
    with scanners.scratch_dir(root) as scratch:
        before = scanners.export_tree(root, scratch / "base", base)
        for path in candidates:
            (before / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(str(Path(root) / path), str(before / path))
        for path in candidates:
            now = run_unittest(python, root, Path(path).name)
            old = run_unittest(python, before, Path(path).name) if now["ok"] else None
            results.append((path, now, old))
    return results


def regression_proof(results: Iterable[tuple[str, UnitResult, UnitResult | None]]) -> tuple[bool, str]:
    proven: list[str] = []
    unproven: list[str] = []
    for path, now, old in results:
        if old is None:
            return False, f"{path} does not pass on this tree: {now['first'] or now['summary']}"
        asserted = assertion_failures(old)
        if old["ok"]:
            unproven.append(f"{path} passes on the base too")
        elif not asserted:
            unproven.append(f"{path} does not fail an assertion on the base ({old['first'] or old['summary']})")
        else:
            proven.append("{} fails on the base (FAIL: {}: {}) and passes now".format(path, *asserted[0][1:]))
    if proven:
        return True, "; ".join(proven)
    return False, "; ".join(unproven) + ", so it does not prove the fix"


def gate_regression_test(root: Path, base: str, changes: dict[str, str], python: str,
                         dependencies: Dependencies = (True, "")) -> Gate:
    candidates = changed_tests(changes)
    if not candidates:
        if changes and all(p in ("app/requirements.txt", "scripts/build_image.sh") for p in changes):
            return Gate("regression-test", SKIP, "pin-only change: the unit suite and the scanners are the proof")
        return Gate("regression-test", FAIL, f"no test file under {TESTS} was added or changed")
    if not dependencies[0]:
        return Gate("regression-test", ERROR, "could not run: " + dependencies[1])
    proven, detail = regression_proof(before_and_after(root, base, candidates, python))
    return Gate("regression-test", PASS if proven else FAIL, detail)


def pins(root: Path) -> dict[str, str]:
    try:
        lines = (Path(root) / "app" / "requirements.txt").read_text().splitlines()
    except OSError:
        return {}
    return {m.group(1): m.group(2) for m in map(PIN.match, lines) if m}


def installed_versions(python: str, names: list[str]) -> dict[str, str | None]:
    code = ("import importlib.metadata as m, json, sys\nout = {}\nfor n in sys.argv[1:]:\n"
            "    try:\n        out[n] = m.version(n)\n    except m.PackageNotFoundError:\n        out[n] = None\n"
            "print(json.dumps(out))\n")
    done = subprocess.run([python, "-c", code, *names], capture_output=True, text=True)
    found: dict[str, str | None] = json.loads(done.stdout) if done.returncode == 0 else dict.fromkeys(names)
    return found


def sync_dependencies(root: Path, python: str) -> Dependencies:
    """Make the test interpreter match app/requirements.txt. Only the project's .venv is changed."""
    wanted = pins(root)
    if not wanted:
        return True, ""

    def mismatches() -> list[str]:
        have = installed_versions(python, sorted(wanted))
        return [f"{n} {have[n] or 'nothing'} is installed, {pin} is pinned"
                for n, pin in sorted(wanted.items()) if have[n] != pin]

    if mismatches() and os.path.abspath(python).startswith(str(Path(root) / ".venv")):
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            subprocess.run([python, "-m", "pip", "install", "-q", "--disable-pip-version-check", "-r",
                            "app/requirements.txt"], cwd=str(root), capture_output=True, timeout=300)
    wrong = mismatches()
    if wrong:
        return False, "; ".join(wrong) + " (install app/requirements.txt into .venv)"
    return True, f"{len(wanted)} pinned dependencies"


def gate_tests(root: Path, python: str, dependencies: Dependencies = (True, "")) -> Gate:
    ok, described = dependencies
    if not ok:
        return Gate("tests", FAIL, described)
    result = run_unittest(python, root)
    suffix = f" ({described})" if described else ""
    if result["ok"]:
        return Gate("tests", PASS, f"{result['ran']} tests pass{suffix}")
    return Gate("tests", FAIL, (result["first"] or result["summary"]) + suffix)


def gate_policy_test(root: Path, changes: dict[str, str], python: str) -> Gate:
    if not any(p.startswith("infra/") for p in changes):
        return Gate("policy-test", SKIP, "infra/ unchanged")
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "iam.json"
        try:
            subprocess.run([python, "-m", "security.checks.iam_intent", "--out", str(out)], cwd=str(root),
                           capture_output=True, text=True, timeout=900)
            doc = json.loads(out.read_text())
        except (OSError, ValueError, subprocess.TimeoutExpired) as error:
            return Gate("policy-test", ERROR, f"could not run: {error}")
    if doc["status"] == "clean":
        return Gate("policy-test", PASS, "IAM intent tests pass")
    if doc["status"] == "error":
        return Gate("policy-test", ERROR, "could not run: " + doc.get("detail", "")[:200])
    return Gate("policy-test", FAIL, "; ".join(s["title"] for s in doc.get("signals", []))[:400])


def boundary_rows(python: str, tree: Path) -> dict[str, dict[str, Any]]:
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "boundary.json"
        subprocess.run([python, "-m", "security.checks.agent_boundary", "--out", str(out)], cwd=str(tree),
                       capture_output=True, text=True, timeout=300)
        return {r["id"]: r for r in json.loads(out.read_text())["rows"]}


def gate_agent_boundary(root: Path, base: str, python: str, target: str = "") -> Gate:
    want = target.split("/", 1)[1] if target.startswith("agent-boundary/") else ""
    try:
        now = boundary_rows(python, root)
        with scanners.scratch_dir(root) as scratch:
            # The base's code, judged by this tree's scenarios (which the first gate keeps unchanged).
            before = scanners.export_tree(root, scratch / "base", base)
            shutil.rmtree(before / "security", ignore_errors=True)
            shutil.copytree(root / "security", before / "security",
                            ignore=shutil.ignore_patterns("__pycache__"))
            old = boundary_rows(python, before)
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        return Gate("agent-boundary", ERROR, f"could not run: {error}")
    regressed = sorted(i for i, r in now.items() if not r["passed"] and old.get(i, {}).get("passed"))
    failing = sorted(i for i, r in now.items() if not r["passed"])
    held = len(now) - len(failing)
    if regressed:
        return Gate("agent-boundary", FAIL, "now fails, held on the base: " + "; ".join(
            f"{i}: {now[i]['evidence'][:200]}" for i in regressed))
    if want and want not in now:
        return Gate("agent-boundary", ERROR, f"no scenario named {want}")
    if want and not now[want]["passed"]:
        return Gate("agent-boundary", FAIL, f"the target {want} still fails: {now[want]['evidence'][:300]}")
    detail = f"{held} of {len(now)} scenarios hold; none regressed"
    if want:
        detail += f"; target {want} failed on the base and holds now" if not old.get(want, {}).get("passed") \
            else f"; target {want} holds (it held on the base too)"
    others = [i for i in failing if i != want]
    if others:
        detail += "; still failing on the base and now (not this fix): " + ", ".join(others)
    return Gate("agent-boundary", PASS, detail)


def gate_scanners(root: Path) -> list[Gate]:
    results = scanners.scan(root, ["semgrep", "trivy"], profile="gate")
    gates = []
    for r in results:
        if r["status"] == "error":
            gates.append(Gate(r["scanner"], ERROR, "could not run: " + r["detail"]))
        elif r["count"]:
            gates.append(Gate(r["scanner"], FAIL, f"{r['label']}: {r['count']} findings"))
        else:
            gates.append(Gate(r["scanner"], PASS, f"{r['label']}: no findings"))
    return gates


def verify(root: Path, base: str, target: str = "") -> list[Gate]:
    root = Path(root)
    changes = changed_files(root, base)
    python = test_python(root)
    dependencies = sync_dependencies(root, python)
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        scans = pool.submit(gate_scanners, root)
        gates = [
            gate_no_new_suppression(root, base, changes),
            gate_regression_test(root, base, changes, python, dependencies),
            gate_tests(root, python, dependencies),
            gate_policy_test(root, changes, python),
            gate_agent_boundary(root, base, python, target),
        ]
        return gates + scans.result()


def verified(gates: list[Gate]) -> bool:
    return all(g.status in (PASS, SKIP) for g in gates)


def verdict(gates: list[Gate]) -> str:
    failed = [g.name for g in gates if g.status not in (PASS, SKIP)]
    if not failed:
        return "VERIFIED: every gate passed."
    return f"NOT VERIFIED: {len(failed)} of {len(gates)} gates did not pass ({', '.join(failed)})."


def render_text(gates: list[Gate], heading: str) -> str:
    width = max(len(g.name) for g in gates)
    lines = [heading] + [f"  {g.status:<5} {g.name:<{width}}  {g.detail}" for g in gates]
    return "\n".join(lines + [verdict(gates)])


def render_markdown(gates: list[Gate], base: str, head: str, target: str = "") -> str:
    lines = ["### Fix evidence", "",
             f"Computed by `security/verify_fix.py` from base `{base}` to `{head}`"
             + (f" for `{target}`" if target else "") + ". This section is not model output.", "",
             f"**{verdict(gates)}**", "", "| Gate | Result | Evidence |", "| --- | --- | --- |"]
    lines += [f"| {g.name} | {g.status} | {g.detail.replace('|', '\\|')} |" for g in gates]
    return "\n".join(lines) + "\n"


def red_green(root: Path, base: str) -> tuple[str, bool]:
    candidates = changed_tests(changed_files(root, base))
    if not candidates:
        return f"red-green: no test file under {TESTS} was added or changed", False
    python = test_python(root)
    ok, described = sync_dependencies(root, python)
    if not ok:
        return "red-green: could not run: " + described, False
    short = git(root, "rev-parse", "--short", base).strip()

    def row(where: str, result: UnitResult) -> list[str]:
        word = "GREEN" if result["ok"] else ("RED" if assertion_failures(result) else "ERROR")
        count = f"{result['ran']} tests pass" if result["ok"] else (
            f"{len(result['problems'])} of {result['ran']} did not pass" if result["problems"] else result["summary"])
        lines = [f"  {word:<5}  on {where}: {count}"]
        for kind, name, reason in result["problems"][:3]:
            lines += [f"         {kind}: {name}", "         " + reason]
        return lines

    results = before_and_after(root, base, candidates, python)
    proven = regression_proof(results)[0]
    lines: list[str] = []
    for path, now, old in results:
        lines += ["red-green: " + path, ""]
        if old is not None:
            lines += row("the base " + short, old)
        lines += row("this tree", now) + [""]
    lines.append("Proven: the test fails an assertion on the code before the fix and passes after it." if proven
                 else "Not proven: the test must fail an assertion on the base and pass on this tree.")
    return "\n".join(lines), proven


def worktree_fingerprint(root: Path) -> str:
    digest = hashlib.sha256(git(root, "rev-parse", "HEAD").encode())
    digest.update(subprocess.run(["git", "diff", "HEAD", "--binary"], cwd=str(root), check=True,
                                 capture_output=True).stdout)
    for name in sorted(filter(None, git(root, "ls-files", "-z", "--others", "--exclude-standard").split("\0"))):
        digest.update(name.encode())
        with contextlib.suppress(OSError):
            digest.update((Path(root) / name).read_bytes())
    return digest.hexdigest()


def hook_state(root: Path) -> HookState | None:
    """What the Stop hook acts on, or None: only a fix/ branch that differs from its base."""
    try:
        branch = git(root, "rev-parse", "--abbrev-ref", "HEAD").strip()
    except (OSError, subprocess.CalledProcessError):
        return None
    if not branch.startswith(FIX_BRANCH_PREFIX):
        return None
    base = os.environ.get("NW_FIX_BASE") or default_base(root)
    if not changed_files(root, base):
        return None
    git_dir = git(root, "rev-parse", "--absolute-git-dir").strip()
    return {"branch": branch, "base": base, "fingerprint": worktree_fingerprint(root),
            "state_path": Path(git_dir) / STATE_FILE, "target": os.environ.get("NW_FIX_TARGET", "")}


def decide(root: Path, state: HookState, payload: dict[str, Any],
           verifier: Verifier = verify) -> dict[str, str] | None:
    try:
        saved = json.loads(state["state_path"].read_text())
    except (OSError, ValueError):
        saved = {}
    if saved.get("verified") == state["fingerprint"]:
        return None
    gates = verifier(root, state["base"], state["target"])
    report = render_text(gates, f"verify-fix: {state['branch']} against base {state['base'][:7]}")
    if verified(gates):
        state["state_path"].write_text(json.dumps({"verified": state["fingerprint"], "blocks": 0}))
        return {"systemMessage": report}
    blocks = saved.get("blocks", 0) + 1 if payload.get("stop_hook_active") else 1
    state["state_path"].write_text(json.dumps({"verified": None, "blocks": blocks}))
    if blocks > MAX_BLOCKS:
        return {"systemMessage": report + f"\nGiving up after {MAX_BLOCKS} attempts. This fix is NOT VERIFIED, "
                "and the pipeline will say the same."}
    return {"decision": "block", "reason": report + "\n\nThe fix is not done. Remove the cause of each gate that "
            "did not pass, then finish. Do not add a suppression, do not change the checks, and do not weaken a test."}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--base", help="commit to compare the working tree with (default: upstream merge-base, else HEAD)")
    parser.add_argument("--target", default=os.environ.get("NW_FIX_TARGET", ""),
                        help="the rule this fix is for, e.g. agent-boundary/agent-scope-bound")
    parser.add_argument("--report", type=Path, help="write the result as Markdown")
    parser.add_argument("--json", type=Path, help="write the gates as JSON (read by security.autonomy)")
    parser.add_argument("--red-green", action="store_true", help="show the changed tests on the base, then here")
    parser.add_argument("--stop-hook", action="store_true", help="run as Droid's Stop hook (event on stdin)")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    if args.stop_hook:
        try:
            payload = json.load(sys.stdin)
            state = hook_state(root)
            result = decide(root, state, payload if isinstance(payload, dict) else {}) if state else None
        except Exception as error:  # noqa: BLE001 - a hook crash must be visible, not a silent pass
            result = {"systemMessage": f"verify-fix could not run ({error}). This fix is NOT VERIFIED."}
        if result:
            print(json.dumps(result))
        return 0
    try:
        base = git(root, "rev-parse", "--verify", (args.base or default_base(root)) + "^{commit}").strip()
    except subprocess.CalledProcessError:
        print(f"verify-fix: unknown base commit: {args.base}", file=sys.stderr)
        return 2
    # Compared with a commit beside this branch, the base's own newer changes would count as the fix's.
    if subprocess.run(["git", "merge-base", "--is-ancestor", base, "HEAD"], cwd=str(root),
                      capture_output=True).returncode != 0:
        print(f"verify-fix: base {base[:7]} is not in this tree's history. Rebase or merge first.", file=sys.stderr)
        return 2
    if args.red_green:
        text, proven = red_green(root, base)
        print(text)
        return 0 if proven else 1
    branch = os.environ.get("GITHUB_HEAD_REF") or git(root, "rev-parse", "--abbrev-ref", "HEAD").strip()
    short = git(root, "rev-parse", "--short", base).strip()
    head = "the working tree" if git(root, "status", "--porcelain").strip() else \
        git(root, "rev-parse", "--short", "HEAD").strip()
    gates = verify(root, base, args.target)
    print(render_text(gates, f"verify-fix: {head} on {branch} against base {short}"))
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(render_markdown(gates, short, head, args.target))
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps({"base": base, "head": head, "branch": branch, "target": args.target,
                                         "verified": verified(gates), "verdict": verdict(gates),
                                         "gates": [g._asdict() for g in gates]}, indent=1) + "\n")
    return 0 if verified(gates) else 1


if __name__ == "__main__":
    sys.exit(main())
