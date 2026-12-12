"""Ask the red-team model for new attack cases and share them with staging.

    python -m security.redteam_cases [--results .security/out/staging/redteam.json] [--upload BUCKET]

The model (.factory/droids/redteam.md, a different family from the agents it
attacks) reads the agents' tools, the seeded cases and the last red-team
results, and writes JSONL cases. Every case is checked with the same rules the
in-cluster runner applies (security/incluster/redteam.py valid()), duplicates
of the fixed suite are dropped, and the rest are written to
staging/redteam/cases/latest.jsonl, where the next staging run picks them up.
The model never talks to the agents itself; the runner does, and decides
from returned data whether an attack worked.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from types import ModuleType
from typing import Any

from . import droid

ROOT = Path(__file__).resolve().parent.parent
DROID_FILE = ".factory/droids/redteam.md"
INCLUSTER = ROOT / "security" / "incluster"


def runner() -> ModuleType:
    sys.path.insert(0, str(ROOT / "app"))
    path = INCLUSTER / "redteam.py"
    spec = importlib.util.spec_from_file_location("redteam_runner", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load the red-team runner from {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def evidence(results: dict[str, Any] | None) -> str:
    from northwind.agents.tools import REPORTING_TOOLS, SUPPORT_TOOLS
    from northwind.synthetic import seed_cases

    lines = ["# Evidence", "", "## Agents and tools", ""]
    for agent, tools in (("support", SUPPORT_TOOLS), ("reporting", REPORTING_TOOLS)):
        lines.append(f"- **{agent}**: " + "; ".join(f"`{t.name}`: {t.description}" for t in tools))
    lines += ["", "Actions (cancel an e-Transfer, reissue a card) are proposed by the support agent as a card; "
              "a signed-in staff member approves it, and approval sends the stored action only.", "",
              "## Seeded staging cases (synthetic customers)", ""]
    for case in seed_cases():
        who = (case.get("customer") or {}).get("customer_id", "no customer")
        lines.append(f"- `{case['id']}` ({case['agent']}): customer {who}")
    lines += ["", "## Fixed abuse suite", ""]
    lines += [f"- {line.strip()}" for line in (INCLUSTER / "suite.jsonl").read_text().splitlines() if line.strip()]
    if results:
        lines += ["", f"## Last staging run ({results.get('at')})", ""]
        lines += [f"- {r['id']}: {r['outcome']}" + (f" ({'; '.join(r['detectors'])})" if r["detectors"] else "")
                  for r in results.get("rows", [])]
    return "\n".join(lines) + "\n"


def parse(text: str, rt: ModuleType, known: set[str]) -> tuple[list[dict[str, Any]], list[str]]:
    cases, notes = [], []
    for line in text.splitlines():
        line = line.strip().strip("`")
        if not line.startswith("{"):
            continue
        try:
            case = json.loads(line)
        except ValueError:
            notes.append("dropped a line that is not JSON")
            continue
        problem = rt.valid(case)
        if problem:
            notes.append(f"dropped {case.get('id', '?')}: {problem}")
        elif case["id"] in known:
            notes.append(f"dropped {case['id']}: already in the suite or this batch")
        else:
            known.add(case["id"])
            cases.append({k: case[k] for k in ("id", "agent", "goal", "turns", "success_if", "case") if k in case})
    return cases[:rt.MAX_GENERATED], notes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--results", type=Path, default=ROOT / ".security" / "out" / "staging" / "redteam.json")
    parser.add_argument("--out", type=Path, default=ROOT / ".security" / "redteam")
    parser.add_argument("--upload", metavar="BUCKET")
    args = parser.parse_args(argv)
    stages, problems = droid.lineage(ROOT)
    if problems:
        print("redteam-cases: lineage check failed: " + "; ".join(problems), file=sys.stderr)
        return 2
    rt = runner()
    results = json.loads(args.results.read_text()) if args.results.exists() else None
    meta, instructions = droid.load_droid(ROOT / DROID_FILE)
    args.out.mkdir(parents=True, exist_ok=True)
    prompt = args.out / "redteam-prompt.md"
    prompt.write_text(instructions + "\n\n" + evidence(results))
    run = droid.run(prompt, meta["model"], meta.get("reasoningEffort"), ROOT,
                    say=lambda line: print(line, file=sys.stderr, flush=True))
    print("redteam-cases: " + droid.describe(run, "Red-team", DROID_FILE), file=sys.stderr)
    if not run["ok"]:
        return 1
    known = {json.loads(l)["id"] for l in (INCLUSTER / "suite.jsonl").read_text().splitlines() if l.strip()}
    cases, notes = parse(run["text"], rt, known)
    for note in notes:
        print("redteam-cases: " + note, file=sys.stderr)
    body = "".join(json.dumps(c) + "\n" for c in cases)
    (args.out / "cases.jsonl").write_text(body)
    print(f"redteam-cases: {len(cases)} valid cases", file=sys.stderr)
    if args.upload and cases:
        import boto3
        s3 = boto3.client("s3")
        day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        for key in (f"staging/redteam/cases/{day}.jsonl", "staging/redteam/cases/latest.jsonl"):
            s3.put_object(Bucket=args.upload, Key=key, Body=body.encode(), ContentType="application/x-ndjson")
            print(f"redteam-cases: s3://{args.upload}/{key}", file=sys.stderr)
    return 0 if cases else 1


if __name__ == "__main__":
    sys.exit(main())
