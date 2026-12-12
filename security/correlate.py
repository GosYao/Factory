"""Signals to root causes, and the deterministic evidence that disproves some of them.

Grouping: one root cause per fix. Every CVE in one Debian source package is
one base-image refresh; every CVE in one Python package is one pin bump; the
same control reported by Trivy and by Semgrep in the same scope is one change.

Disproof needs computed evidence, never a model's opinion:
  - not deployed       the path is not part of any image or manifest
  - not applicable     the rendered manifests contradict the finding
  - not loaded         the runtime probe shows the package is never loaded
  - accepted risk      a person recorded the acceptance in policy/accepted-risks.json
Everything else stays open and goes to the ranking.
"""
from __future__ import annotations

import fnmatch
import json
import re
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

from .findings import SEVERITIES, Signal
from .reach import Graph

ROOT = Path(__file__).resolve().parent.parent
POLICY = ROOT / "security" / "policy"
OPEN, DISPROVED, FALSE_POSITIVE, ACCEPTED = "open", "disproved", "false positive", "accepted risk"


def policy(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((POLICY / name).read_text())
    return data


@dataclass
class RootCause:
    key: str
    kind: str
    control: str
    title: str
    signals: list[Signal]
    components: list[str]
    fix: str = ""
    status: str = OPEN
    reason: str = ""
    facts: list[str] = field(default_factory=list)
    score: dict[str, Any] = field(default_factory=dict)

    @property
    def severity(self) -> str:
        return min((s.severity for s in self.signals), key=SEVERITIES.index)

    @property
    def sources(self) -> list[str]:
        return sorted({s.source for s in self.signals})

    @property
    def paths(self) -> list[str]:
        return sorted({s.path for s in self.signals if s.path})

    def to_dict(self) -> dict[str, Any]:
        return {"key": self.key, "kind": self.kind, "control": self.control, "title": self.title,
                "severity": self.severity, "sources": self.sources, "components": self.components,
                "paths": self.paths, "fix": self.fix, "status": self.status, "reason": self.reason,
                "facts": self.facts, "score": self.score,
                "signals": [{"id": s.id, "source": s.source, "rule": s.rule, "severity": s.severity,
                             "location": s.location, "title": s.title, "message": s.message, "facts": s.facts,
                             "demonstrated": s.demonstrated, "precondition": s.precondition}
                            for s in self.signals]}


def components_for(path: str) -> tuple[list[str], str]:
    for rule in policy("assets.json")["paths"]:
        if fnmatch.fnmatch(path, rule["glob"]):
            return rule["components"], rule.get("note", "")
    return [], ""


def control_of(signal: Signal) -> str:
    wanted = f"{signal.source}:{signal.rule}"
    controls: dict[str, list[str]] = policy("equivalences.json")["controls"]
    for control, members in controls.items():
        if wanted in members:
            return control
    return wanted


def group(signals: list[Signal], graph: Graph) -> list[RootCause]:
    scope_rule = policy("equivalences.json")["scope"]
    image_workloads = sorted(graph.workloads)
    unique: dict[str, Signal] = {}
    for s in signals:
        unique.setdefault(s.id, s)
    buckets: dict[str, list[Signal]] = {}
    meta: dict[str, tuple[str, str]] = {}
    for s in unique.values():
        if s.kind == "vuln-os":
            key = f"vuln-os|{s.source_package}"
            meta[key] = ("vuln-os", f"debian:{s.source_package}")
        elif s.kind == "vuln-lang":
            key = f"vuln-lang|{s.package.lower()}"
            meta[key] = ("vuln-lang", f"python:{s.package.lower()}")
        else:
            control = control_of(s)
            scope = scope_rule.get(s.kind, "file")
            where = str(Path(s.path).parent) if scope == "directory" else s.path
            key = f"{control}|{where}"
            meta[key] = (s.kind, control)
        buckets.setdefault(key, []).append(s)
    causes = []
    for key, members in sorted(buckets.items()):
        kind, control = meta[key]
        if kind in ("vuln-os", "vuln-lang"):
            components = image_workloads
        else:
            components = sorted({c for s in members for c in components_for(s.path)[0]})
        causes.append(RootCause(key=key, kind=kind, control=control, title=title_for(kind, control, members),
                                signals=members, components=components, fix=fix_for(kind, members)))
    return causes


def title_for(kind: str, control: str, members: list[Signal]) -> str:
    cves = sorted({s.rule for s in members})
    if kind == "vuln-os":
        pkgs = sorted({s.package for s in members})
        return (f"Debian {members[0].source_package} in the base image ({', '.join(pkgs[:4])}"
                f"{'…' if len(pkgs) > 4 else ''}): {len(cves)} CVE{'s' if len(cves) != 1 else ''}")
    if kind == "vuln-lang":
        return f"Python {members[0].package} {members[0].installed}: {len(cves)} CVE{'s' if len(cves) != 1 else ''}"
    if len(members) == 1:
        return members[0].title
    places = sorted({s.location for s in members})
    return f"{members[0].title} ({len(places)} places)"


def fix_for(kind: str, members: list[Signal]) -> str:
    if kind in ("vuln-os", "vuln-lang"):
        fixed = sorted({f"{s.package} {s.fixed}" for s in members if s.fixed})
        if not fixed:
            return "No fixed version published yet."
        target = "rebuild on a base image that has" if kind == "vuln-os" else "pin"
        return f"{target} " + ", ".join(fixed[:4]) + ("…" if len(fixed) > 4 else "")
    return ""


# ------------------------------------------------------------------ evidence

def spawns_processes(root: Path = ROOT) -> list[str]:
    hits = []
    for path in sorted((root / "app" / "northwind").rglob("*.py")):
        text = path.read_text()
        for pattern in (r"\bsubprocess\b", r"os\.system\(", r"os\.popen\(", r"os\.exec\w*\(", r"\bpty\b"):
            if re.search(pattern, text):
                hits.append(str(path.relative_to(root)))
                break
    return hits


def covers(match: dict[str, Any], cause: RootCause) -> bool:
    """An acceptance closes a cause only if it covers every signal in it.

    A cause can hold several files (misconfigurations are grouped by directory)
    and later scans can add signals to it, so matching any one signal would
    silently accept findings the person never saw. "message", when given, pins
    the exact text the scanner reported, so a new hit in the same file reopens it.
    """
    def covered(s: Signal) -> bool:
        return (match.get("rule") in (None, cause.control, f"{s.source}:{s.rule}")
                and match.get("path") in (None, s.path)
                and match.get("message") in (None, s.message))
    return bool(cause.signals) and all(covered(s) for s in cause.signals)


def apply_evidence(causes: list[RootCause], graph: Graph, runtime: dict[str, Any] | None, root: Path = ROOT,
                   today: date | None = None) -> None:
    today = today or date.today()
    accepted = policy("accepted-risks.json")["accepted"]
    spawners = spawns_processes(root)
    loaded_os = set((runtime or {}).get("loaded_os_packages", []))
    imported = {d.lower() for d in (runtime or {}).get("imported_python_dists", [])}
    runtime_note = (runtime or {}).get("note", "")
    for cause in causes:
        paths = cause.paths
        # accepted risk first: it is a person's decision and outranks everything computed.
        for entry in accepted:
            if covers(entry["match"], cause) and date.fromisoformat(entry["expires"]) >= today:
                cause.status, cause.reason = ACCEPTED, (
                    f"accepted by {entry['approved_by']} on {entry['approved_on']} until {entry['expires']}: "
                    f"{entry['rationale']}")
        if cause.status != OPEN:
            continue
        if cause.kind not in ("vuln-os", "vuln-lang") and paths and not cause.components:
            notes = {components_for(p)[1] for p in paths} - {""}
            cause.status, cause.reason = DISPROVED, "not deployed: " + ("; ".join(sorted(notes)) or
                                                                        "the path is in no image or manifest")
            continue
        if cause.control == "k8s.image-pinned" and graph.edge_controls.get("images_pinned"):
            cause.status, cause.reason = DISPROVED, (
                "not applicable to what is deployed: the scanner read the source manifests, and the manifests "
                "kubectl kustomize renders pin every image by digest")
            continue
        if cause.kind == "vuln-os":
            if runtime is None:
                cause.facts.append("runtime reachability not measured (no current probe result)")
            elif spawners:
                cause.facts.append("the app can start processes (" + ", ".join(spawners) +
                                   "), so an unloaded OS package may still run")
            else:
                pkgs = {s.package for s in cause.signals}
                hit = sorted(pkgs & loaded_os)
                if hit:
                    cause.facts.append("loaded by the Python process at runtime: " + ", ".join(hit) +
                                       (f" ({runtime_note})" if runtime_note else ""))
                else:
                    cause.status, cause.reason = DISPROVED, (
                        "not loaded at runtime: none of " + ", ".join(sorted(pkgs)) + " is mapped into the "
                        "Python process, and the app code starts no other processes" +
                        (f" ({runtime_note})" if runtime_note else ""))
        elif cause.kind == "vuln-lang":
            package = cause.signals[0].package.lower()
            if runtime is None:
                cause.facts.append("runtime reachability not measured (no current probe result)")
            elif package in imported:
                cause.facts.append(f"{package} is imported by the running app")
            else:
                cause.status, cause.reason = DISPROVED, (
                    f"not loaded at runtime: {package} is installed in the image but no app process imports it" +
                    (f" ({runtime_note})" if runtime_note else ""))
