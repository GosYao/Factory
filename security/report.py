"""Markdown for people: the ranked queue, and the release sign-off report.

Everything in these reports comes from queue.json and the gate results. The
model's text appears only where it is labelled as the model's, and never in
place of a computed fact.
"""
from __future__ import annotations

from typing import Any

from .ranking import TIERS

TIER_ORDER = [name for name, _ in TIERS]


def cell(value: object) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def subject(queue: dict[str, Any]) -> str:
    s = queue["subject"]
    scope = " (this change's tree only)" if s.get("scope") == "tree" else ""
    return f"{'the working tree on ' if s['dirty'] else ''}`{s['branch']}` at `{s['head']}`{scope}"


def funnel_lines(f: dict[str, Any]) -> list[str]:
    closed = ", ".join(f"{n} {why}" for why, n in sorted(f["closed_by_evidence"].items())) or "none"
    by_source = ", ".join(f"{src} {n}" for src, n in sorted(f["by_source"].items()))
    return [
        f"**{f['raw_signals']} signals → {f['actionable']} actionable ({f['actionable_pct']}%).**", "",
        "| Stage | Count | What happened |", "| --- | --- | --- |",
        f"| Signals | {f['raw_signals']} | {by_source} |",
        f"| Unique | {f['unique_signals']} | the same CVE in one package, or the same rule in one file, counted once |",
        f"| Root causes | {f['root_causes']} | one per fix: a Debian source package, a Python pin, one control in one place |",
        f"| Closed by evidence | {f['root_causes'] - f['open']} | {closed} |",
        f"| Open and ranked | {f['open']} | " + ", ".join(f"{f['tiers'][t]} {t}" for t in TIER_ORDER) + " |",
        f"| Actionable | {f['actionable']} | fix now + fix soon; together they cover {f['signals_in_actionable']} of the signals |",
    ]


def queue_markdown(queue: dict[str, Any]) -> str:
    causes = {c["key"]: c for c in queue["causes"]}
    m = queue["model"]
    lines = [f"## Security queue: {subject(queue)}", "",
             "Ranked by `Risk = 100 × S × E × B × X × C` (see `docs/SECURITY.md`). Tiers come from the score: "
             "70+ fix now (2 days), 40–69 fix soon (14 days), below 40 backlog. Nothing here closes a finding; "
             "closed items are closed by computed evidence or a person's recorded acceptance.", ""]
    if queue["problems"]:
        lines += ["> **Incomplete:** " + "; ".join(queue["problems"]) + ".", ""]
    lines += funnel_lines(queue["funnel"]) + [""]
    lines += ["### Incumbent gates (authoritative pass/fail)", ""]
    lines += [f"- {g['label']}: " + ({"clean": "pass", "findings": f"**fail**, {g['count']} findings",
                                       "error": f"**could not run**: {g['detail']}"}[g["status"]])
              for g in queue["gates"]] or ["- not run in this job"]
    lines += ["", "### Ranked queue", ""]
    if not m["used"]:
        lines += [f"_{UNRANKED_NOTE(m['problem'])}_", ""]
    lines += ["| # | Tier | Risk | Root cause | Components | Signals | S·E·B·X·C |",
              "| --- | --- | --- | --- | --- | --- | --- |"]
    for row in queue["order"]:
        c = causes[row["key"]]
        f = c["score"]["factors"]
        moved = f" (formula #{row['formula_rank']})" if row["rank"] != row["formula_rank"] else ""
        lines.append(f"| {row['rank']}{moved} | {c['score']['tier']} | {c['score']['risk']} | {cell(c['title'])} | "
                     f"{', '.join(c['components'])} | {len(c['signals'])} | "
                     f"{f['S'][0]}·{f['E'][0]}·{f['B'][0]}·{f['X'][0]}·{f['C'][0]} |")
    if m["departures"]:
        lines += ["", "**Model departures from the formula's order** (each justified, or the order would not be used):", ""]
        for d in m["departures"]:
            lines.append(f"- {causes[d['key']]['title']}: #{d['formula_rank']} → {d['model_rank']}. {d['justification']}")
    actionable = [r for r in queue["order"] if causes[r["key"]]["score"]["tier"] != "backlog"]
    if actionable:
        lines += ["", "### Why each actionable item scores what it does", ""]
    for row in actionable:
        c = causes[row["key"]]
        lines.append(f"**{row['rank']}. {c['title']}** — risk {c['score']['risk']}, {c['score']['tier']}")
        lines += [f"- {k} {c['score']['factors'][k][0]}: {c['score']['factors'][k][1]}" for k in "SEBXC"]
        if c["fix"]:
            lines.append(f"- Fix: {c['fix']}")
        lines += [f"- {fact}" for fact in c["facts"]]
        if row["reason"]:
            lines.append(f"- Triage model: {row['reason']}")
        lines.append("")
    closed = [c for c in queue["causes"] if c["status"] != "open"]
    if closed:
        lines += ["### Closed by evidence", "", "| Root cause | Status | Evidence |", "| --- | --- | --- |"]
        lines += [f"| {cell(c['title'])} | {c['status']} | {cell(c['reason'])} |" for c in closed]
    lines += ["", "### Sources", ""]
    lines += [f"- {s['label']}: {s['status']}, {s['count']} findings" + (f" ({s['detail']})" if s["detail"] else "")
              for s in queue["sources"]]
    lines += [f"- Exploit intelligence: {queue['intel']}", f"- Runtime reachability: {queue['runtime']}"]
    edge = queue["reach"]["edge_controls"]
    lines += ["", "### Reach graph (computed from manifests and Terraform)", ""]
    for comp, info in queue["reach"]["components"].items():
        lines.append(f"- **{comp}**: {info['exposure'] or 'not a workload'}; reaches {', '.join(info['data']) or 'nothing'}")
    if queue["reach"]["unknown"]:
        lines.append("- Not modelled (treated as fully exposed): " + "; ".join(queue["reach"]["unknown"]))
    if edge:
        lines.append(f"- Edge: WAF {'on' if edge.get('waf') else 'off'}, TLS {'on' if edge.get('tls') else 'off'}, "
                     f"images {'pinned by digest' if edge.get('images_pinned') else 'not pinned'}")
    lines += ["", m["line"]]
    if m["notes"]:
        lines += ["", "Triage model notes (unverified):"] + [f"- {n[5:].strip()}" for n in m["notes"]]
    return "\n".join(lines) + "\n"


def marker(key: str) -> str:
    return f"<!-- northwind-security:{key} -->"


def cause_markdown(cause: dict[str, Any], row: dict[str, Any] | None = None) -> str:
    """One root cause: the body of its GitHub issue, and what the fix droid is given."""
    s = cause["score"]
    lines = [marker(cause["key"]), f"**{s['tier']}**, risk {s['risk']}" +
             (f", due in {s['sla_days']} days" if s.get("sla_days") else "") +
             (f", queue #{row['rank']}" if row else ""), "",
             f"- Root cause key: `{cause['key']}`", f"- Kind: {cause['kind']}; sources: {', '.join(cause['sources'])}",
             f"- Components: {', '.join(cause['components']) or 'none'}",
             f"- Paths: {', '.join(f'`{p}`' for p in cause['paths'][:8]) or '-'}", "",
             "**Score** (`Risk = 100 × S × E × B × X × C`):", ""]
    lines += [f"- {k} {s['factors'][k][0]}: {s['factors'][k][1]}" for k in "SEBXC"]
    if cause["fix"]:
        lines += ["", f"**Fix:** {cause['fix']}"]
    if cause["facts"]:
        lines += ["", "**Computed evidence:**", ""] + [f"- {f}" for f in cause["facts"]]
    lines += ["", "**Signals:**", ""]
    for sig in cause["signals"][:20]:
        lines.append(f"- {sig['source']} `{sig['rule']}` ({sig['severity']}) at `{sig['location']}`: {sig['title']}")
        if sig.get("demonstrated"):
            lines += [f"  - {sig['message']}"] if sig.get("message") else []
            lines += [f"  - Reproduction: {fact}" for fact in sig.get("facts", [])[:4]]
            if sig.get("precondition"):
                lines.append(f"  - Attacker needs first: {sig['precondition']}")
    if len(cause["signals"]) > 20:
        lines.append(f"- … and {len(cause['signals']) - 20} more")
    if row and row.get("reason"):
        lines += ["", f"_Triage model ({'departure' if row['rank'] != row['formula_rank'] else 'reason'}, "
                      f"unverified):_ {row['reason']}"]
    return "\n".join(lines) + "\n"

def UNRANKED_NOTE(problem: str) -> str:
    return f"Model ranking not used ({problem}). The formula's order is shown. Human review required."


def signoff_markdown(queue: dict[str, Any], release: dict[str, Any]) -> str:
    """The security sign-off a reviewer approves before production.

    ``release``: {"ref", "image", "gates": [{name, status, detail}], "verified_fixes": [...],
                  "redteam": {...} | None, "posture": {...} | None, "decision": str, "blockers": [...]}
    """
    causes = {c["key"]: c for c in queue["causes"]}
    open_now = [causes[r["key"]] for r in queue["order"] if causes[r["key"]]["score"]["tier"] == "fix now"]
    open_soon = [causes[r["key"]] for r in queue["order"] if causes[r["key"]]["score"]["tier"] == "fix soon"]
    lines = [f"# Security sign-off: {release['ref']}", "",
             f"Image `{release['image']}`. Generated {queue['generated']}.", "",
             f"## Decision: {release['decision']}", ""]
    if release["blockers"]:
        lines += ["Blocking production:"] + [f"- {b}" for b in release["blockers"]] + [""]
    lines += ["A person in the `production` environment's reviewer list approves this deployment. "
              "This report is the evidence; it does not approve anything itself.", "", "## Gates", "",
              "| Gate | Result | Detail |", "| --- | --- | --- |"]
    lines += [f"| {g['name']} | {g['status']} | {cell(g.get('detail', ''))} |" for g in release["gates"]]
    lines += ["", "## Signals to actions", ""] + funnel_lines(queue["funnel"])
    lines += ["", "## Open fix-now items", ""]
    lines += [f"- {c['title']} (risk {c['score']['risk']})" for c in open_now] or ["None."]
    lines += ["", "## Open fix-soon items (14-day SLA)", ""]
    lines += [f"- {c['title']} (risk {c['score']['risk']})" for c in open_soon] or ["None."]
    lines += ["", "## Accepted risks in force", ""]
    accepted = [c for c in queue["causes"] if c["status"] == "accepted risk"]
    lines += [f"- {c['title']}: {c['reason']}" for c in accepted] or ["None."]
    for section, key in (("Agent red-team (staging)", "redteam"), ("Runtime posture (staging)", "posture")):
        lines += ["", f"## {section}", ""]
        data = release.get(key)
        if not data:
            lines.append("Not run for this release; a reviewer should treat this as missing evidence.")
            continue
        lines.append(f"{data['summary']} (run {data.get('run', '?')}, {data.get('when', '?')}).")
        lines += [f"- {row}" for row in data.get("rows", [])]
    if release.get("verified_fixes"):
        lines += ["", "## Fixes in this release", ""] + [f"- {f}" for f in release["verified_fixes"]]
    lines += ["", queue["model"]["line"]]
    return "\n".join(lines) + "\n"
