"""The score, the tiers, and when a model's proposed order may be used."""
import json
import shutil
import tempfile
import unittest
from collections.abc import Iterable
from pathlib import Path

from security import droid, ranking
from security.correlate import RootCause
from security.findings import Signal
from security.intel import Intel
from security.reach import Graph, Workload

ROOT = Path(__file__).resolve().parents[2]


class FakeIntel(Intel):
    def __init__(self, kev: Iterable[str] = (), epss: dict[str, float] | None = None,
                 available: bool = True) -> None:
        self.kev = set(kev) if available else None
        self.epss = (epss or {}) if available else None


def graph() -> Graph:
    g = Graph()
    g.workloads = {"workspace": Workload("workspace", "Deployment", "workspace", {}, [])}
    g.internet = ["workspace"]
    g.edge_controls = {"waf": True, "tls": True}
    g.direct_data = {"workspace": ["customer-orders"]}
    return g


def cause(key: str, severity: str = "HIGH", rule: str = "CVE-1", kind: str = "vuln-os", demonstrated: bool = False,
          cwe: Iterable[str] = ()) -> RootCause:
    s = Signal(source="trivy", rule=rule, severity=severity, kind=kind, title=key, package="p", source_package=key,
               demonstrated=demonstrated, cwe=list(cwe))
    return RootCause(key=key, kind=kind, control=key, title=key, signals=[s], components=["workspace"])


class Score(unittest.TestCase):
    def test_tier_boundaries(self) -> None:
        self.assertEqual(ranking.tier_of(70.0), "fix now")
        self.assertEqual(ranking.tier_of(69.9), "fix soon")
        self.assertEqual(ranking.tier_of(40.0), "fix soon")
        self.assertEqual(ranking.tier_of(39.9), "backlog")

    def test_known_exploited_critical_on_the_internet_is_fix_now(self) -> None:
        c = cause("a", severity="CRITICAL")
        c.facts.append("loaded by the Python process at runtime: p")
        score = ranking.score(c, graph(), FakeIntel(kev=["CVE-1"]))
        self.assertEqual(score["risk"], 100.0)
        self.assertEqual(score["tier"], "fix now")

    def test_unavailable_intel_is_never_read_as_unexploited(self) -> None:
        e, why = ranking.exploitability(cause("a"), FakeIntel(available=False))
        self.assertEqual(e, 0.6)
        self.assertIn("unavailable", why)

    def test_a_control_lowers_exposure_only_with_probe_evidence(self) -> None:
        c = cause("a", kind="code", rule="r", cwe=["CWE-79: XSS"])
        claim = {"controls": [{"name": "WAF", "blocked": True, "evidence": "", "applies_to": {"cwe": ["CWE-79"]}}]}
        proof = {"controls": [{"name": "WAF", "blocked": True, "evidence": "probe 7: 403",
                               "applies_to": {"cwe": ["CWE-79"]}}]}
        self.assertEqual(ranking.exposure(c, graph(), claim)[0], 1.0)
        self.assertEqual(ranking.exposure(c, graph(), proof)[0], 0.5)

    def test_every_factor_carries_its_reason(self) -> None:
        score = ranking.score(cause("a"), graph(), FakeIntel(epss={"CVE-1": 0.2}))
        for k in "SEBXC":
            self.assertTrue(str(score["factors"][k][1]))


class ModelClaims(unittest.TestCase):
    def review_cause(self, severity: str = "CRITICAL", demonstrated: bool = False,
                     also: Signal | None = None) -> RootCause:
        s = Signal(source="droid-review", rule="CWE-639", severity=severity, kind="code", title="t",
                   path="app/northwind/workspace/server.py", demonstrated=demonstrated)
        return RootCause(key="k", kind="code", control="droid-review:CWE-639", title="t",
                         signals=[s] + ([also] if also else []), components=["workspace"])

    def test_a_model_review_alone_stays_in_the_backlog(self) -> None:
        score = ranking.score(self.review_cause(), graph(), FakeIntel())
        self.assertEqual(score["factors"]["C"][0], ranking.MODEL_CLAIM_C)
        self.assertEqual(score["tier"], "backlog")

    def test_another_source_or_a_demonstration_raises_confidence(self) -> None:
        semgrep = Signal(source="semgrep", rule="r", severity="HIGH", kind="code", title="t",
                         path="app/northwind/workspace/server.py")
        self.assertEqual(ranking.confidence(self.review_cause(also=semgrep))[0], 0.95)
        self.assertEqual(ranking.confidence(self.review_cause(demonstrated=True))[0], 1.0)


class Merge(unittest.TestCase):
    def setUp(self) -> None:
        self.ranked = ranking.rank([cause("a", "CRITICAL", demonstrated=True), cause("b", "HIGH", demonstrated=True),
                                    cause("c", "LOW")], graph(), FakeIntel())
        self.tiers = [c.score["tier"] for c in self.ranked]

    def answer(self, order: list[int], reasons: dict[int, str] | None = None) -> str:
        reasons = reasons or {}
        return "\n".join(f"{r}. #{n} {self.tiers[n - 1]}: {reasons.get(n, 'kept in formula order.')}"
                         for r, n in enumerate(order, 1))

    def test_formula_order_is_used_when_the_model_agrees(self) -> None:
        m = ranking.merge(self.ranked, self.answer([1, 2, 3]))
        self.assertTrue(m.used_model)
        self.assertEqual(m.departures, [])

    def test_a_justified_departure_within_a_tier_is_used(self) -> None:
        a, b = self.tiers[0], self.tiers[1]
        self.assertEqual(a, b)
        why = "DEPARTURE: one change to the base image fixes both, and this one unblocks the other."
        m = ranking.merge(self.ranked, self.answer([2, 1, 3], {2: why, 1: why}))
        self.assertTrue(m.used_model, m.problem)
        self.assertEqual([c.key for c in m.order], ["b", "a", "c"])
        self.assertEqual(len(m.departures), 2)

    def test_an_unjustified_departure_rejects_the_whole_proposal(self) -> None:
        m = ranking.merge(self.ranked, self.answer([2, 1, 3]))
        self.assertFalse(m.used_model)
        self.assertIn("without a justification", m.problem)
        self.assertEqual([c.key for c in m.order], ["a", "b", "c"])

    def test_the_model_cannot_move_a_tier(self) -> None:
        text = "1. #1 fix now: x.\n2. #2 fix now: x.\n3. #3 fix now: promoted."
        m = ranking.merge(self.ranked, text)
        self.assertFalse(m.used_model)

    def test_a_lower_tier_above_a_higher_one_is_rejected(self) -> None:
        why = "DEPARTURE: the reason given is long enough to count as a sentence of justification."
        m = ranking.merge(self.ranked, self.answer([3, 1, 2], {3: why, 1: why, 2: why}))
        self.assertFalse(m.used_model)
        self.assertIn("lower tier", m.problem)

    def test_an_incomplete_ranking_is_rejected(self) -> None:
        m = ranking.merge(self.ranked, "1. #1 fix now: x.")
        self.assertFalse(m.used_model)
        self.assertIn("not a complete ranking", m.problem)


class Lineage(unittest.TestCase):
    def tree(self, **models: str) -> Path:
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        shutil.copytree(ROOT / "security" / "policy", tmp / "security" / "policy")
        shutil.copytree(ROOT / ".factory" / "droids", tmp / ".factory" / "droids")
        for stage, model in models.items():
            path = tmp / ".factory" / "droids" / f"{stage}.md"
            text = path.read_text()
            meta_model = text.split("model: ", 1)[1].split("\n", 1)[0]
            path.write_text(text.replace(f"model: {meta_model}", f"model: {model}", 1))
        return tmp

    def test_the_repository_line_up_passes(self) -> None:
        stages, problems = droid.lineage(ROOT)
        self.assertEqual(problems, [])
        self.assertEqual(stages["triage"]["family"], "zhipu")
        self.assertEqual(stages["fix"]["family"], "openai")
        self.assertEqual(stages["verify"]["family"], "xai")
        self.assertEqual(stages["redteam"]["family"], "moonshot")
        self.assertEqual(stages["security_review"]["family"], "xai")

    def test_an_author_family_model_is_refused(self) -> None:
        _, problems = droid.lineage(self.tree(fix="claude-sonnet-5"))
        self.assertTrue(any("fix" in p and "anthropic" in p for p in problems))

    def test_verifier_and_fixer_must_differ(self) -> None:
        _, problems = droid.lineage(self.tree(verify="gpt-5.4"))
        self.assertTrue(any("verify" in p and "fix" in p for p in problems))

    def test_an_unknown_family_is_refused(self) -> None:
        _, problems = droid.lineage(self.tree(triage="inkling"))
        self.assertTrue(any("not in a known family" in p for p in problems))

    def test_the_security_review_differs_from_the_author_and_the_fixer(self) -> None:
        _, problems = droid.lineage(self.tree(**{"security-review": "claude-opus-5-5"}))
        self.assertTrue(any("security_review" in p and "author" in p for p in problems))
        _, problems = droid.lineage(self.tree(**{"security-review": "gpt-6.1-sol"}))
        self.assertTrue(any("security_review" in p and "fix" in p for p in problems))

    def test_red_team_differs_from_the_agents_it_attacks(self) -> None:
        _, problems = droid.lineage(self.tree(redteam="claude-haiku-5-5"))
        self.assertTrue(any("redteam" in p and "agent_runtime" in p for p in problems))


if __name__ == "__main__":
    unittest.main()
