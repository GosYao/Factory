"""Exploit intelligence for CVEs: CISA's Known Exploited Vulnerabilities list and FIRST EPSS.

Both are public feeds. Results are cached for a day under .security/intel/.
When a feed cannot be reached the answer is None and the ranking says so;
it never assumes a CVE is unexploited because the lookup failed.
"""
from __future__ import annotations

import hashlib
import json
import time
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any, TypeVar

ROOT = Path(__file__).resolve().parent.parent
CACHE = ROOT / ".security" / "intel"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
DAY = 86400

_T = TypeVar("_T")


def _fetch(url: str, timeout: int = 30) -> dict[str, Any] | None:
    request = urllib.request.Request(url, headers={"User-Agent": "northwind-security/1"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 - fixed https URLs
            payload: dict[str, Any] = json.loads(response.read().decode())
            return payload
    except (OSError, ValueError):
        return None


def _cached(name: str, loader: Callable[[], _T | None]) -> _T | None:
    CACHE.mkdir(parents=True, exist_ok=True)
    path = CACHE / name
    if path.exists() and time.time() - path.stat().st_mtime < DAY:
        # The cache file holds what this loader returned on an earlier run.
        cached: _T = json.loads(path.read_text())
        return cached
    value = loader()
    if value is not None:
        path.write_text(json.dumps(value))
    return value


def kev() -> set[str] | None:
    data = _cached("kev.json", lambda: _fetch(KEV_URL))
    if not data:
        return None
    return {v["cveID"] for v in data.get("vulnerabilities", [])}


def epss(cves: list[str]) -> dict[str, float] | None:
    cves = sorted({c for c in cves if c.startswith("CVE-")})
    if not cves:
        return {}
    key = "epss-" + hashlib.sha256(",".join(cves).encode()).hexdigest()[:16] + ".json"

    def load() -> dict[str, float] | None:
        scores: dict[str, float] = {}
        for i in range(0, len(cves), 80):
            chunk = cves[i:i + 80]
            data = _fetch(EPSS_URL + "?" + urllib.parse.urlencode({"cve": ",".join(chunk)}))
            if data is None:
                return None
            for row in data.get("data", []):
                scores[row["cve"]] = float(row.get("epss", 0))
        return scores

    return _cached(key, load)


class Intel:
    """What the ranking asks: is a CVE known exploited, and how likely is exploitation."""

    def __init__(self, cves: list[str], offline: bool = False) -> None:
        self.kev: set[str] | None = None if offline else kev()
        self.epss: dict[str, float] | None = None if offline else epss(cves)

    def describe(self) -> str:
        parts = ["CISA KEV " + ("loaded" if self.kev is not None else "unavailable"),
                 "FIRST EPSS " + ("loaded" if self.epss is not None else "unavailable")]
        return ", ".join(parts)
