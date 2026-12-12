import unittest
from typing import Any

from security import issues
from security.ranking import SLA_DAYS


def cause(key: str, risk: float, tier: str, status: str = "open", reason: str = "") -> dict[str, Any]:
    return {"key": key, "kind": "agent", "title": f"Title {key}", "severity": "HIGH", "sources": ["droid"],
            "components": ["workspace"], "paths": [], "fix": "", "status": status, "reason": reason,
            "facts": [], "signals": [],
            "score": {"risk": risk, "tier": tier, "sla_days": SLA_DAYS[tier],
                      "factors": {k: [1.0, "x"] for k in "SEBXC"}}}


def queue(*causes: dict[str, Any]) -> dict[str, Any]:
    open_ = [c for c in causes if c["status"] == "open"]
    return {"generated": "2026-12-02T00:00:00Z", "problems": [],
            "subject": {"branch": "main", "head": "abc1234", "dirty": False},
            "causes": list(causes),
            "order": [{"rank": i, "formula_rank": i, "key": c["key"], "reason": ""} for i, c in enumerate(open_, 1)]}


def issue(number: int, key: str, tier: str) -> dict[str, Any]:
    return {"number": number, "title": f"[{tier}] Title {key}", "body": f"<!-- northwind-security:{key} -->\nold",
            "labels": [{"name": "security"}, {"name": issues.TIER_LABEL[tier]}]}


class IssuePlanTest(unittest.TestCase):
    def test_every_open_tier_gets_an_issue_with_its_tier_label(self) -> None:
        q = queue(cause("a", 80.0, "fix now"), cause("b", 43.2, "fix soon"), cause("c", 12.0, "backlog"))
        created = {key: labels for action, _, key, _, _, labels, _ in issues.plan(q, []) if action == "create"}
        self.assertEqual(created, {"a": ["security", "security:fix-now"], "b": ["security", "security:fix-soon"],
                                   "c": ["security", "security:backlog"]})

    def test_a_score_dropping_to_backlog_relabels_instead_of_closing(self) -> None:
        actions = issues.plan(queue(cause("b", 30.0, "backlog")), [issue(4, "b", "fix soon")])
        self.assertEqual([(a, n, t, labels) for a, n, _, t, _, labels, _ in actions],
                         [("update", 4, "[backlog] Title b", ["security", "security:backlog"])])

    def test_closed_by_evidence_or_no_longer_reported_closes(self) -> None:
        q = queue(cause("gone", 20.0, "backlog", status="disproved", reason="not loaded at runtime"))
        actions = issues.plan(q, [issue(5, "gone", "backlog"), issue(6, "fixed", "fix soon")])
        closes = {n: comment for a, n, *_, comment in actions if a == "close"}
        self.assertIn("closed by evidence: disproved: not loaded at runtime", closes[5])
        self.assertIn("treated as fixed", closes[6])

    def test_unchanged_issue_is_left_alone(self) -> None:
        q = queue(cause("c", 12.0, "backlog"))
        (_, _, _, title, body, _, _), = issues.plan(q, [])
        existing = {"number": 7, "title": title, "body": body.replace("2026-12-02", "2026-12-01"),
                    "labels": [{"name": "security"}, {"name": "security:backlog"}]}
        self.assertEqual(issues.plan(q, [existing]), [])


if __name__ == "__main__":
    unittest.main()
