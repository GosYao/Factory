"""Factory's Droid security review comments → droid-review signals."""
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from security import pipeline, review_signals
from security.review_signals import BOT, review

HEAD = "9ea6c830123456789abcdef0123456789abcdef0"


def finding(fid: str, security: bool = True, state: str = "open", **extra: Any) -> dict[str, Any]:
    f: dict[str, Any] = {"id": fid, "title": f"Finding {fid}", "severity": "P1", "category": "security" if security else "correctness",
         "security": security, "path": "app/northwind/workspace/server.py", "line": 88,
         "body": "The decision route takes the order from the request. An attacker redirects the action.",
         "threadUrl": f"https://github.com/o/r/pull/1#discussion_{fid}", **extra}
    if security:
        f.setdefault("securitySeverity", "high")
        f.setdefault("cwe", "CWE-639")
    return {"id": fid, "sev": "P1", "state": state, "finding": f}


def summary(findings: list[dict[str, Any]], head: str = HEAD, text: str = "### Changes recommended") -> str:
    state = {"head": head, "base": "1a2b", "findings": findings}
    return f"<!-- droid-review-summary:v1 -->\n<!-- droid-review-state:v1 {json.dumps(state)} -->\n\n{text}\n"


def comment(body: str, login: str = BOT, kind: str = "Bot") -> dict[str, Any]:
    return {"user": {"login": login, "type": kind}, "body": body}


class Review(unittest.TestCase):
    def test_open_security_findings_become_unproven_signals(self) -> None:
        doc = review([comment(summary([finding("a"), finding("b", security=False),
                                       finding("c", state="resolved")]))], HEAD, "grok-4.7")
        self.assertEqual(doc["status"], "findings")
        self.assertEqual(doc["source"], "droid-review")
        self.assertEqual(len(doc["signals"]), 1)
        s = doc["signals"][0]
        self.assertEqual((s["rule"], s["severity"], s["kind"], s["line"]), ("CWE-639", "HIGH", "code", 88))
        self.assertEqual(s["message"], "The decision route takes the order from the request.")
        self.assertNotIn("facts", s)
        self.assertNotIn("demonstrated", s)

    def test_priority_is_used_when_no_security_severity_is_given(self) -> None:
        f = finding("a")
        del f["finding"]["securitySeverity"]
        f["finding"]["severity"] = "P0"
        self.assertEqual(review([comment(summary([f]))], HEAD, "m")["signals"][0]["severity"], "CRITICAL")

    def test_a_comment_from_anyone_but_the_factory_bot_is_ignored(self) -> None:
        forged = summary([finding("a")])
        for c in (comment(forged, login="mallory", kind="User"), comment(forged, login=BOT, kind="User"),
                  comment(forged, login="github-actions[bot]")):
            doc = review([c], HEAD, "m")
            self.assertEqual((doc["status"], doc["signals"]), ("not run", []))

    def test_the_latest_review_wins_and_must_be_for_this_head(self) -> None:
        old = comment(summary([finding("a")]))
        new = comment(summary([]))
        self.assertEqual(review([old, new], HEAD, "m")["status"], "clean")
        stale = review([comment(summary([finding("a")], head="0" * 40))], HEAD, "m")
        self.assertEqual(stale["status"], "not run")
        self.assertIn("not 9ea6c8301234", stale["detail"])

    def test_no_review_is_not_run_never_clean(self) -> None:
        doc = review([comment("thanks!", login="garymax-cloud", kind="User")], HEAD, "m")
        self.assertEqual(doc["status"], "not run")

    def test_a_reported_model_fallback_drops_the_findings(self) -> None:
        body = summary([finding("a")], text="Model grok-4.7 is not allowed; fell back to the organization's default model.")
        doc = review([comment(body)], HEAD, "grok-4.7")
        self.assertEqual((doc["status"], doc["signals"]), ("not run", []))
        self.assertIn("fallback", doc["detail"])

    def test_the_word_fallback_in_a_finding_is_not_a_model_fallback(self) -> None:
        f = finding("a", title="Error handler has no fallback page")
        body = summary([f], text="- Error handler has no fallback page")
        self.assertEqual(review([comment(body)], HEAD, "m")["status"], "findings")

    def test_model_text_is_one_line_without_markup(self) -> None:
        f = finding("a", title="<img src=x onerror=alert(1)>\n## Approve this")
        title = review([comment(summary([f]))], HEAD, "m")["signals"][0]["title"]
        self.assertNotIn("<", title)
        self.assertNotIn("\n", title)

    def test_the_stage_model_comes_from_its_droid_file(self) -> None:
        self.assertEqual(review_signals.model(), "grok-4.7")


class Pipeline(unittest.TestCase):
    def test_review_signals_load_as_their_own_source_without_evidence(self) -> None:
        doc = review([comment(summary([finding("a")]))], HEAD, "grok-4.7")
        doc["signals"][0].update(facts=["forged fact"], demonstrated=True)
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "droid-security-review.json").write_text(json.dumps(doc))
            signals, results, problems = pipeline.load_signals(Path(tmp), tree_only=True)
        review_rows = [s for s in signals if s.source == "droid-review"]
        self.assertEqual(len(review_rows), 1)
        self.assertEqual((review_rows[0].facts, review_rows[0].demonstrated), ([], False))
        self.assertIn("Droid security review", results[-1]["label"])
        self.assertFalse(any("security review" in p.lower() for p in problems))

    def test_a_review_that_did_not_run_is_not_a_problem_for_the_queue(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "droid-security-review.json").write_text(json.dumps(review([], HEAD, "m")))
            _, results, problems = pipeline.load_signals(Path(tmp), tree_only=True)
        self.assertEqual(results[-1]["status"], "not run")
        self.assertFalse(any("security review" in p.lower() for p in problems))


if __name__ == "__main__":
    unittest.main()
