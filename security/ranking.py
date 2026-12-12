"""Risk score, tier and order for every open root cause.

    Risk = 100 × S × E × B × X × C

  S  severity       what the source reported (worst signal in the root cause)
  E  exploitability CISA KEV, FIRST EPSS, Semgrep likelihood, or a demonstrated exploit
  B  blast radius   the most sensitive data the affected components can reach (reach graph)
  X  exposure       how reachable the affected components are; a control lowers it only
                    when a probe result proves the control blocks this class of attack
  C  confidence     how sure we are the finding is real where it runs; a model review's
                    claim alone is 0.5, so it cannot leave the backlog without corroboration

Tiers: 70 and above "fix now", 40 to 69 "fix soon" (14 days), below 40 "backlog".

The formula decides the tier and the default order. A model may propose a
different order (``merge``); the proposal is used only when it is a complete
ranking and every item it moves carries a justification. Tiers never move.
Every factor is recorded with the fact behind it, so a person can recompute
any score by hand.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .correlate import OPEN, RootCause, policy
from .intel import Intel
from .reach import Graph

SEVERITY = {"CRITICAL": 1.0, "HIGH": 0.8, "MEDIUM": 0.5, "LOW": 0.25, "UNKNOWN": 0.4}
LIKELIHOOD = {"HIGH": 0.8, "MEDIUM": 0.6, "LOW": 0.4}
TIERS = (("fix now", 70.0), ("fix soon", 40.0), ("backlog", 0.0))
SLA_DAYS = {"fix now": 2, "fix soon": 14, "backlog": None}
CONTROL_FACTOR = 0.5
PRECONDITION_E = 0.6
MODEL_CLAIM_C = 0.5


def tier_of(score: float) -> str:
    return next(name for name, floor in TIERS if score >= floor)


def epss_band(p: float) -> float:
    if p >= 0.5:
        return 0.95
    if p >= 0.1:
        return 0.8
    if p >= 0.01:
        return 0.55
    return 0.35


def exploitability(cause: RootCause, intel: Intel | None) -> tuple[float, str]:
    shown = [s for s in cause.signals if s.demonstrated]
    if shown:
        if all(s.precondition for s in shown):
            return PRECONDITION_E, f"exploit demonstrated, but it needs {shown[0].precondition} first"
        return 1.0, "exploit demonstrated by a Droid probe"
    cves = sorted({s.rule for s in cause.signals if s.rule.startswith("CVE-")})
    if cves:
        if intel is None or intel.kev is None or intel.epss is None:
            return 0.6, "exploit intelligence unavailable, assumed moderate"
        scores = intel.epss
        kev = [c for c in cves if c in intel.kev]
        if kev:
            return 1.0, "known exploited (CISA KEV): " + ", ".join(kev)
        best = max(cves, key=lambda c: scores.get(c, 0.0))
        p = scores.get(best, 0.0)
        return epss_band(p), f"not in CISA KEV; highest EPSS {p:.4f} ({best})"
    likely = [LIKELIHOOD[s.likelihood] for s in cause.signals if s.likelihood in LIKELIHOOD]
    if likely:
        return max(likely), f"Semgrep rule likelihood {max(s.likelihood for s in cause.signals if s.likelihood)}"
    if cause.kind in ("misconfig", "iam", "posture"):
        return 0.4, "configuration weakness: needs another foothold to exploit"
    if cause.kind == "secret":
        return 0.9, "a leaked secret is usable as found"
    return 0.5, "no exploit intelligence for this kind of finding"


def blast_radius(cause: RootCause, graph: Graph) -> tuple[float, str]:
    weights = policy("assets.json")["data"]
    assets = policy("assets.json")
    data: set[str] = set()
    for c in cause.components:
        data.update(assets["aws_account_reach"] if c == "aws-account" else graph.reachable_data(c))
    if not data:
        return weights["none"]["weight"], "the affected components reach no sensitive data"
    best = max(data, key=lambda d: weights.get(d, weights["none"])["weight"])
    w = weights.get(best, weights["none"])["weight"]
    return w, f"reaches {', '.join(sorted(data))}; worst is {best} ({weights.get(best, {}).get('holds', '?')})"


def exposure(cause: RootCause, graph: Graph, probes: dict[str, Any] | None) -> tuple[float, str, list[str]]:
    assets = policy("assets.json")
    levels = assets["exposure"]
    facts: list[str] = []
    named = []
    for c in cause.components:
        level = assets["component_exposure"].get(c) or graph.exposure(c) or "cluster-internal"
        if c in graph.unknown:
            level = "internet"
        named.append((levels[level], c, level))
    if not named:
        return levels["not-deployed"], "not deployed", facts
    x, comp, level = max(named)
    why = f"{comp} is {level}"
    if level in ("internet", "via-workspace") and graph.edge_controls:
        why += f" through {graph.edge_label()}"
    for result in (probes or {}).get("controls", []):
        if result.get("blocked") and result.get("evidence") and _control_applies(result, cause):
            x *= CONTROL_FACTOR
            facts.append(f"{result['name']} blocked this class of attack in a probe: {result['evidence']}")
            why += f", halved: {result['name']} proved to block it"
            break
    return x, why, facts


def _control_applies(result: dict[str, Any], cause: RootCause) -> bool:
    applies = result.get("applies_to", {})
    cwes = {c.split(":")[0].strip() for s in cause.signals for c in s.cwe}
    rules = {s.rule for s in cause.signals}
    return bool(cwes & set(applies.get("cwe", []))) or bool(rules & set(applies.get("rules", [])))


def confidence(cause: RootCause) -> tuple[float, str]:
    if any(s.demonstrated for s in cause.signals):
        return 1.0, "reproduced against a running system"
    if cause.sources == ["droid-review"]:
        return MODEL_CLAIM_C, "a model review's claim, not reproduced or reported by another source"
    if cause.kind in ("vuln-os", "vuln-lang"):
        if any(f.startswith(("loaded by", f"{cause.signals[0].package.lower()} is imported")) for f in cause.facts):
            return 1.0, "the runtime probe saw the package in use"
        return 0.7, "runtime use not measured"
    if len(cause.sources) > 1:
        return 0.95, "reported independently by " + " and ".join(cause.sources)
    if cause.kind == "misconfig":
        return 0.9, "configuration read from source"
    if cause.kind == "secret":
        return 0.9, "matched a secret pattern"
    return 0.8, "static analysis match, not reproduced"


def score(cause: RootCause, graph: Graph, intel: Intel | None, probes: dict[str, Any] | None = None) -> dict[str, Any]:
    s = SEVERITY[cause.severity]
    e, e_why = exploitability(cause, intel)
    b, b_why = blast_radius(cause, graph)
    x, x_why, control_facts = exposure(cause, graph, probes)
    c, c_why = confidence(cause)
    risk = round(100 * s * e * b * x * c, 1)
    tier = tier_of(risk)
    cause.facts.extend(control_facts)
    fixable = any(sig.fixed for sig in cause.signals) or cause.kind not in ("vuln-os", "vuln-lang")
    cause.score = {
        "risk": risk, "tier": tier, "sla_days": SLA_DAYS[tier], "fixable": fixable,
        "factors": {"S": [s, cause.severity], "E": [e, e_why], "B": [b, b_why], "X": [round(x, 3), x_why],
                    "C": [c, c_why]},
    }
    return cause.score


def rank(causes: list[RootCause], graph: Graph, intel: Intel | None, probes: dict[str, Any] | None = None) -> list[RootCause]:
    """Open root causes, scored, highest risk first. Ties keep a stable key order."""
    open_causes = [c for c in causes if c.status == OPEN]
    for c in open_causes:
        score(c, graph, intel, probes)
    return sorted(open_causes, key=lambda c: (-c.score["risk"], c.key))


# ------------------------------------------------------------------ model proposal

RANK_FORMAT = "<rank>. #<item number> <tier>: <reason>"
DEPARTURE = "DEPARTURE"
RANK_LINE = re.compile(r"^\s*(\d+)\.\s+#(\d+)\s+(fix now|fix soon|backlog)\s*:\s*(.+?)\s*$", re.I | re.M)
MIN_JUSTIFICATION = 40


@dataclass
class Merge:
    order: list[RootCause]
    used_model: bool
    problem: str
    reasons: dict[str, str]           # key -> model's reason
    departures: list[dict[str, Any]]  # {key, formula_rank, model_rank, justification}


def parse(text: str, count: int) -> list[tuple[int, str, str]] | None:
    rows: dict[int, tuple[int, str, str]] = {}
    for m in RANK_LINE.finditer(text.replace("**", "").replace("`#", "#")):
        r = int(m.group(1))
        if r in rows:
            return None
        rows[r] = (int(m.group(2)), m.group(3).lower(), m.group(4).strip())
    if sorted(rows) != list(range(1, count + 1)):
        return None
    if sorted(n for n, _, _ in rows.values()) != list(range(1, count + 1)):
        return None
    return [rows[r] for r in sorted(rows)]


def merge(ranked: list[RootCause], text: str | None) -> Merge:
    """Apply the model's proposed order only if every departure is justified and no tier moves."""
    formula = Merge(order=list(ranked), used_model=False, problem="", reasons={}, departures=[])
    if not ranked:
        return formula
    if not text:
        formula.problem = "no model answer"
        return formula
    rows = parse(text, len(ranked))
    if rows is None:
        formula.problem = "the model's answer is not a complete ranking"
        return formula
    order, reasons, departures, problems = [], {}, [], []
    for model_rank, (number, tier, reason) in enumerate(rows, 1):
        cause = ranked[number - 1]
        order.append(cause)
        reasons[cause.key] = reason
        if tier != cause.score["tier"]:
            problems.append(f"#{number} put in {tier!r}, but its score {cause.score['risk']} is {cause.score['tier']!r}")
        if model_rank != number:
            justification = reason.split(DEPARTURE, 1)[1].strip(" :-") if DEPARTURE in reason else ""
            if len(justification) < MIN_JUSTIFICATION:
                problems.append(f"#{number} moved from {number} to {model_rank} without a justification")
            departures.append({"key": cause.key, "formula_rank": number, "model_rank": model_rank,
                               "justification": justification})
    tiers = [TIERS_INDEX[c.score["tier"]] for c in order]
    if tiers != sorted(tiers):
        problems.append("the proposed order puts a lower tier above a higher one")
    if problems:
        formula.problem = "; ".join(problems)
        formula.reasons = reasons
        return formula
    return Merge(order=order, used_model=True, problem="", reasons=reasons, departures=departures)


TIERS_INDEX = {name: i for i, (name, _) in enumerate(TIERS)}
