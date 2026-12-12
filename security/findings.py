"""One shape for every signal, whatever produced it.

Trivy, Semgrep and Droid's own checks report in different formats. Each is
normalized into a Signal here. Nothing in this module is model output, except
the claims of Factory's Droid security review (source ``droid-review``, from
security/review_signals.py), which carry no facts and rank as unproven.

A signal's ``id`` is stable across runs: it leaves out line numbers and
anything else that moves when unrelated code changes, so the same problem
seen twice, or in two places a scanner reports separately (a package listed
in requirements.txt and installed in the image), has one id.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
SEMGREP_SEVERITY = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}

# What kind of problem a signal is. The ranking and the root-cause grouping
# both read this.
KINDS = ("vuln-os", "vuln-lang", "secret", "misconfig", "code", "agent", "posture", "iam", "abuse")


@dataclass
class Signal:
    source: str                    # trivy | semgrep | droid | droid-review
    rule: str                      # scanner rule, CVE, or Droid check id
    severity: str                  # one of SEVERITIES, as the source reported it
    kind: str                      # one of KINDS
    title: str
    path: str = ""                 # repository path, or the image target for OS packages
    line: int | None = None
    origin: str = "repo"           # repo | image:<digest> | staging | live
    package: str = ""
    installed: str = ""
    fixed: str = ""
    fix_status: str = ""           # trivy's status: fixed, affected, fix_deferred, will_not_fix
    source_package: str = ""       # Debian source package, for grouping
    cwe: list[str] = field(default_factory=list)
    url: str = ""
    message: str = ""
    likelihood: str = ""           # semgrep metadata, when present
    facts: list[str] = field(default_factory=list)   # computed evidence, never model text
    demonstrated: bool = False     # a Droid probe reproduced it against a running system
    precondition: str = ""         # what an attacker must already control for the exploit to work
    id: str = ""

    def __post_init__(self) -> None:
        self.severity = self.severity.upper() if self.severity.upper() in SEVERITIES else "UNKNOWN"
        if self.kind not in KINDS:
            raise ValueError(f"unknown signal kind {self.kind!r}")
        if not self.id:
            self.id = fingerprint(self)

    @property
    def location(self) -> str:
        if self.package:
            return f"{self.package} {self.installed}".strip()
        return f"{self.path}:{self.line}" if self.line else self.path

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Signal":
        known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
        return cls(**known)


def fingerprint(s: Signal) -> str:
    if s.kind in ("vuln-os", "vuln-lang"):
        # A CVE in one package is one problem, wherever the scanner saw it.
        parts = [s.kind, s.rule, s.package.lower()]
    elif s.source == "droid":
        parts = [s.source, s.rule, s.path]
    else:
        parts = [s.source, s.rule, s.path]
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:16]


def first_sentence(text: str) -> str:
    text = " ".join((text or "").split())
    end = text.find(". ")
    return text if end < 0 else text[:end + 1]


def from_trivy(payload: dict[str, Any], origin: str = "repo") -> list[Signal]:
    out: list[Signal] = []
    for result in payload.get("Results") or []:
        target = result.get("Target", "")
        klass = result.get("Class", "")
        # Vulnerabilities do not name the Debian source package; the package list does.
        sources = {(p.get("Identifier") or {}).get("UID") or p.get("ID"): p.get("SrcName")
                   for p in result.get("Packages") or [] if p.get("SrcName")}
        for item in result.get("Vulnerabilities") or []:
            uid = (item.get("PkgIdentifier") or {}).get("UID") or item.get("PkgID")
            kind = "vuln-os" if klass == "os-pkgs" else "vuln-lang"
            out.append(Signal(
                source="trivy", rule=item.get("VulnerabilityID", ""), severity=item.get("Severity", ""),
                kind=kind, title=item.get("Title") or item.get("VulnerabilityID", ""),
                path=target if origin == "repo" else "", origin=origin,
                package=item.get("PkgName", ""), installed=item.get("InstalledVersion", ""),
                fixed=item.get("FixedVersion", "") or "", fix_status=item.get("Status", "") or "",
                source_package=sources.get(uid) or item.get("SrcName") or item.get("PkgName", ""),
                cwe=list(item.get("CweIDs") or []), url=item.get("PrimaryURL", "") or "",
                message=first_sentence(item.get("Description", ""))))
        for item in result.get("Secrets") or []:
            out.append(Signal(
                source="trivy", rule=item.get("RuleID", ""), severity=item.get("Severity", ""), kind="secret",
                title=item.get("Title", "") or "Secret", path=target, line=item.get("StartLine"), origin=origin,
                message=f"Secret detected by rule {item.get('RuleID', '')}."))
        for item in result.get("Misconfigurations") or []:
            if item.get("Status") not in (None, "FAIL"):
                continue
            meta = item.get("CauseMetadata") or {}
            out.append(Signal(
                source="trivy", rule=item.get("ID") or item.get("AVDID", ""), severity=item.get("Severity", ""),
                kind="misconfig", title=item.get("Title", ""), path=target, line=meta.get("StartLine"),
                origin=origin, url=item.get("PrimaryURL", "") or "",
                message=first_sentence(item.get("Message") or item.get("Description", ""))))
    return out


def from_semgrep(payload: dict[str, Any], origin: str = "repo") -> list[Signal]:
    out: list[Signal] = []
    for item in payload.get("results", []):
        extra = item.get("extra", {})
        meta = extra.get("metadata", {}) or {}
        cwe = meta.get("cwe", [])
        path = item.get("path", "")
        out.append(Signal(
            source="semgrep", rule=item.get("check_id", ""),
            severity=SEMGREP_SEVERITY.get(extra.get("severity", ""), "UNKNOWN"),
            kind="misconfig" if path.endswith((".tf", ".yaml", ".yml")) else "code",
            title=first_sentence(extra.get("message", "")), path=path,
            line=item.get("start", {}).get("line"), origin=origin,
            cwe=[cwe] if isinstance(cwe, str) else list(cwe),
            likelihood=str(meta.get("likelihood", "")).upper(),
            message=" ".join(extra.get("message", "").split())))
    return out


def from_droid(rows: list[dict[str, Any]], origin: str = "repo", source: str = "droid") -> list[Signal]:
    """Droid's own checks already report in this shape; validate them like any input."""
    if source not in ("droid", "droid-review"):
        raise ValueError(f"unknown Droid source {source!r}")
    out = []
    for row in rows:
        row = dict(row)
        row["source"] = source
        if source == "droid-review":
            # A model's claim is never computed evidence or a demonstration.
            row["facts"], row["demonstrated"] = [], False
        row.setdefault("origin", origin)
        out.append(Signal.from_dict(row))
    return out


def load(path: Path) -> list[Signal]:
    return [Signal.from_dict(row) for row in json.loads(Path(path).read_text())]


def dump(signals: list[Signal], path: Path) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps([s.to_dict() for s in signals], indent=1) + "\n")
