"""Signals → root causes → evidence → ranked queue → report.

    python -m security.pipeline --scan-dir .security/out [--runtime probe.json]
                                [--probes controls.json] [--no-model]

Reads the scanner results ``security.scanners`` wrote (signals-*.json for the
tree, image-trivy.json for the deployed image), Droid's own signals
(droid-*.json), and optional probe results from staging. Everything up to the
score is deterministic. The triage model (named in .factory/droids/triage.md)
then proposes an order; ``ranking.merge`` uses it only when every departure is
justified. Writes queue.json (for the issue and workflow jobs) and report.md
(for people).
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections import Counter
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import correlate, droid, findings, intel, ranking, reach
from .correlate import ACCEPTED, DISPROVED, OPEN

ROOT = Path(__file__).resolve().parent.parent
TRIAGE_FILE = ".factory/droids/triage.md"
UNRANKED = "Model ranking unavailable; the formula's order is used. Human review required."


def git(*args: str) -> str:
    try:
        return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return ""


def load_signals(scan_dir: Path, tree_only: bool = False) -> tuple[list[findings.Signal], list[dict[str, Any]], list[str]]:
    """(signals, scanner results, problems). A scanner that could not run is a problem, never clean."""
    signals: list[findings.Signal] = []
    results, problems = [], []
    names = ("signals-trivy.json", "signals-semgrep.json") + (() if tree_only else ("image-trivy.json",))
    for name in names:
        path = scan_dir / name
        if not path.exists():
            problems.append(f"{name} is missing: that source was not scanned")
            continue
        result = json.loads(path.read_text())
        results.append({k: result.get(k) for k in ("scanner", "profile", "label", "status", "count", "detail")})
        if result["status"] == "error":
            problems.append(f"{result['label']} could not run: {result['detail']}")
            continue
        payload = result["payload"] or {}
        if result["scanner"] == "semgrep":
            signals += findings.from_semgrep(payload)
        elif result["profile"] == "image":
            digest = (payload.get("Metadata", {}).get("RepoDigests") or [payload.get("ArtifactName", "")])[0]
            signals += findings.from_trivy(payload, origin="image:" + digest.rsplit("@", 1)[-1])
        else:
            signals += findings.from_trivy(payload)
    for path in sorted(scan_dir.glob("droid-*.json")):
        doc = json.loads(path.read_text())
        results.append({"scanner": "droid", "profile": doc.get("check", path.stem), "label": doc.get("label", path.stem),
                        "status": doc.get("status", "findings"), "count": len(doc.get("signals", [])),
                        "detail": doc.get("detail", "")})
        if doc.get("status") == "error":
            problems.append(f"{doc.get('label', path.stem)} could not run: {doc.get('detail', '')}")
        signals += findings.from_droid(doc.get("signals", []), origin=doc.get("origin", "repo"),
                                       source=doc.get("source", "droid"))
    return signals, results, problems


def gates(scan_dir: Path) -> list[dict[str, Any]]:
    out = []
    for name in ("gate-semgrep.json", "gate-trivy.json"):
        path = scan_dir / name
        if path.exists():
            r = json.loads(path.read_text())
            out.append({"label": r["label"], "status": r["status"], "count": r["count"], "detail": r["detail"]})
    return out


def funnel(signals: list[findings.Signal], causes: list[correlate.RootCause], ranked: list[correlate.RootCause]) -> dict[str, Any]:
    reasons: Counter[str] = Counter()
    for c in causes:
        if c.status == DISPROVED:
            reasons[c.reason.split(":", 1)[0]] += 1
        elif c.status == ACCEPTED:
            reasons["accepted risk"] += 1
    tiers = Counter(c.score["tier"] for c in ranked)
    actionable = [c for c in ranked if c.score["tier"] in ("fix now", "fix soon")]
    raw = len(signals)
    return {
        "raw_signals": raw,
        "by_source": dict(Counter(s.source for s in signals)),
        "unique_signals": len({s.id for s in signals}),
        "root_causes": len(causes),
        "closed_by_evidence": dict(reasons),
        "open": len(ranked),
        "tiers": {t: tiers.get(t, 0) for t, _ in ranking.TIERS},
        "actionable": len(actionable),
        "actionable_pct": round(100 * len(actionable) / raw, 1) if raw else 0.0,
        "signals_in_actionable": sum(len(c.signals) for c in actionable),
    }


def evidence_for_model(ranked: list[correlate.RootCause], graph: reach.Graph, intel_line: str) -> str:
    lines = ["# Evidence for the queue", "", "Computed by `security/pipeline.py`. Use it as given.", "",
             f"Exploit intelligence: {intel_line}.", "", "## Reach graph", ""]
    for comp, info in graph.to_dict()["components"].items():
        lines.append(f"- {comp}: {info['exposure'] or 'not a workload'}; reaches {', '.join(info['data']) or 'nothing'}")
        lines += [f"  - path: {chain}" for chain in info["chains"]]
    lines += ["", "## Items in the formula's order", ""]
    for n, c in enumerate(ranked, 1):
        f = c.score["factors"]
        lines.append(f"{n}. [{c.score['tier']}] risk {c.score['risk']}: {c.title}")
        lines.append(f"   - key: {c.key}; kind: {c.kind}; sources: {', '.join(c.sources)}; signals: {len(c.signals)}")
        lines.append(f"   - components: {', '.join(c.components) or 'none'}; paths: {', '.join(c.paths[:5]) or '-'}")
        for k in "SEBXC":
            lines.append(f"   - {k} = {f[k][0]}: {f[k][1]}")
        if c.fix:
            lines.append(f"   - fix: {c.fix}")
        lines += [f"   - fact: {fact}" for fact in c.facts]
        rules = sorted({s.rule for s in c.signals})
        lines.append(f"   - rules: {', '.join(rules[:12])}{' …' if len(rules) > 12 else ''}")
    return "\n".join(lines) + "\n"


def triage(ranked: list[correlate.RootCause], graph: reach.Graph, intel_line: str, work: Path, use_model: bool,
           say: Callable[[str], None]) -> tuple[ranking.Merge, dict[str, Any] | None]:
    if not ranked:
        return ranking.merge(ranked, None), None
    meta, instructions = droid.load_droid(ROOT / TRIAGE_FILE)
    prompt = work / "triage-prompt.md"
    prompt.write_text(instructions + "\n\n" + evidence_for_model(ranked, graph, intel_line))
    if not use_model:
        merged = ranking.merge(ranked, None)
        merged.problem = "model not run (--no-model)"
        return merged, None
    stages, problems = droid.lineage(ROOT)
    if problems:
        merged = ranking.merge(ranked, None)
        merged.problem = "model lineage check failed: " + "; ".join(problems)
        return merged, None
    run = droid.run(prompt, meta["model"], meta.get("reasoningEffort"), ROOT, say=say)
    (work / "triage-answer.md").write_text(run["text"])
    return ranking.merge(ranked, run["text"] if run["ok"] else None), run


def build(scan_dir: Path, runtime: dict[str, Any] | None, probes: dict[str, Any] | None, offline: bool,
          use_model: bool, work: Path, say: Callable[[str], None] = lambda line: None,
          tree_only: bool = False) -> dict[str, Any]:
    signals, results, problems = load_signals(scan_dir, tree_only)
    graph = reach.build(ROOT)
    causes = correlate.group(signals, graph)
    correlate.apply_evidence(causes, graph, runtime)
    cves = [s.rule for s in signals if s.rule.startswith("CVE-")]
    feeds = intel.Intel(cves, offline=offline)
    ranked = ranking.rank(causes, graph, feeds, probes)
    say(f"pipeline: {len(signals)} signals, {len(causes)} root causes, {len(ranked)} open")
    merged, run = triage(ranked, graph, feeds.describe(), work, use_model, say)
    numbers = {c.key: n for n, c in enumerate(ranked, 1)}
    order = []
    for rank_no, c in enumerate(merged.order, 1):
        order.append({"rank": rank_no, "formula_rank": numbers[c.key], "key": c.key,
                      "reason": merged.reasons.get(c.key, "") if merged.used_model else ""})
    return {
        "schema": 1,
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "subject": {"branch": git("rev-parse", "--abbrev-ref", "HEAD"), "head": git("rev-parse", "--short", "HEAD"),
                    "dirty": bool(git("status", "--porcelain")),
                    "scope": "tree" if tree_only else "tree, deployed image and staging evidence"},
        "sources": results, "problems": problems, "gates": gates(scan_dir),
        "intel": feeds.describe(), "runtime": (runtime or {}).get("note", "not measured"),
        "reach": graph.to_dict(),
        "funnel": funnel(signals, causes, ranked),
        "causes": [c.to_dict() for c in causes],
        "order": order,
        "model": {"used": merged.used_model, "problem": merged.problem, "departures": merged.departures,
                  "line": droid.describe(run, "Triage", TRIAGE_FILE) if run else
                  f"**Triage model:** not run: {merged.problem}.",
                  "notes": [line.strip() for line in ((run or {}).get("text") or "").splitlines()
                            if line.strip().startswith("Note:")][:5]},
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--scan-dir", type=Path, default=ROOT / ".security" / "out")
    parser.add_argument("--runtime", type=Path, help="runtime probe result (loaded packages)")
    parser.add_argument("--probes", type=Path, help="control probe results (WAF, NetworkPolicy, ...)")
    parser.add_argument("--out-dir", type=Path, default=ROOT / ".security" / "queue")
    parser.add_argument("--offline", action="store_true", help="do not fetch CISA KEV or FIRST EPSS")
    parser.add_argument("--no-model", action="store_true", help="skip the triage model")
    parser.add_argument("--tree-only", action="store_true",
                        help="this change's tree only: no deployed-image scan or staging evidence (pull requests)")
    args = parser.parse_args(argv)

    def say(line: str) -> None:
        print(line, file=sys.stderr, flush=True)

    args.out_dir.mkdir(parents=True, exist_ok=True)
    # security.staging writes these next to the scan results when staging evidence is current.
    # Staging measured the deployed image, not this tree, so a tree-only run ignores them.
    if not args.tree_only:
        args.runtime = args.runtime or next(iter([p for p in [args.scan_dir / "runtime.json"] if p.exists()]), None)
        args.probes = args.probes or next(iter([p for p in [args.scan_dir / "probes.json"] if p.exists()]), None)
    runtime = json.loads(args.runtime.read_text()) if args.runtime else None
    probes = json.loads(args.probes.read_text()) if args.probes else None
    queue = build(args.scan_dir, runtime, probes, args.offline, not args.no_model, args.out_dir, say, args.tree_only)
    from . import report
    (args.out_dir / "queue.json").write_text(json.dumps(queue, indent=1) + "\n")
    (args.out_dir / "report.md").write_text(report.queue_markdown(queue))
    f = queue["funnel"]
    say(f"pipeline: {f['raw_signals']} signals → {f['actionable']} actionable ({f['actionable_pct']}%); "
        f"wrote {args.out_dir / 'report.md'}")
    return 2 if queue["problems"] else 0


if __name__ == "__main__":
    sys.exit(main())
