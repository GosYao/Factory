"""The fix verifier and the autonomy decision refuse what they should."""
import json
import unittest
from pathlib import Path

from security import autonomy, verify_fix

ROOT = Path(__file__).resolve().parents[2]
POLICY = json.loads((ROOT / "security" / "policy" / "autonomy.json").read_text())
VERIFIED = {"verified": True, "verdict": "VERIFIED: every gate passed."}
PATCH = {"app/requirements.txt": (["httpx==0.28.0"], ["httpx==0.28.1"])}


class Suppressions(unittest.TestCase):
    def problems(self, changes, before, after):
        return verify_fix.suppression_problems(changes, before.get, after.get)

    def test_a_new_nosemgrep_is_refused(self):
        p = self.problems({"app/northwind/x.py": "M"}, {"app/northwind/x.py": "a = 1\n"},
                          {"app/northwind/x.py": "a = 1\nb = eval(x)  # nosemgrep\n"})
        self.assertTrue(any("adds a suppression" in x for x in p))

    def test_changing_a_judge_is_refused(self):
        for path in (".github/workflows/pr.yml", ".factory/hooks.json", "security/ranking.py", "Makefile",
                     "AGENTS.md", "infra/terraform/tests/iam.tftest.hcl", ".trivyignore"):
            self.assertTrue(self.problems({path: "M"}, {}, {}), path)

    def test_a_weakened_test_is_refused(self):
        old = "def test_a(self):\n    self.assertEqual(1, 1)\n    self.assertTrue(x)\n"
        p = self.problems({"app/tests/test_x.py": "M"}, {"app/tests/test_x.py": old},
                          {"app/tests/test_x.py": "def test_a(self):\n    self.assertEqual(1, 1)\n"})
        self.assertTrue(any("fewer assertions" in x for x in p))

    def test_an_existing_marker_is_not_new(self):
        text = "x = 1  # nosemgrep: rule\n"
        self.assertEqual(self.problems({"app/northwind/x.py": "M"}, {"app/northwind/x.py": text},
                                       {"app/northwind/x.py": text + "y = 2\n"}), [])


class RegressionProof(unittest.TestCase):
    def result(self, ok, problems=()):
        return {"ok": ok, "ran": 1, "first": "", "summary": "", "problems": list(problems)}

    def test_red_then_green_is_proof(self):
        proven, _ = verify_fix.regression_proof(
            [("app/tests/test_x.py", self.result(True), self.result(False, [("FAIL", "t", "AssertionError")]))])
        self.assertTrue(proven)

    def test_an_error_on_the_base_is_not_proof(self):
        proven, detail = verify_fix.regression_proof(
            [("app/tests/test_x.py", self.result(True), self.result(False, [("ERROR", "t", "ImportError")]))])
        self.assertFalse(proven)
        self.assertIn("does not fail an assertion", detail)

    def test_green_on_both_is_not_proof(self):
        proven, _ = verify_fix.regression_proof([("app/tests/test_x.py", self.result(True), self.result(True))])
        self.assertFalse(proven)


class Autonomy(unittest.TestCase):
    def decide(self, changes=PATCH, tier="fix soon", gates=VERIFIED, review="APPROVE", branch="fix/httpx"):
        return autonomy.decide(changes, tier, gates, review, branch, POLICY)

    def test_a_verified_approved_patch_bump_is_l2(self):
        self.assertEqual(self.decide()["level"], "L2")

    def test_protected_paths_are_never_l2(self):
        result = self.decide(changes={"app/northwind/agents/server.py": (["a"], ["b"])})
        self.assertEqual(result["level"], "L1")
        self.assertTrue(any("protected" in r for r in result["reasons"]))

    def test_a_minor_bump_is_not_a_patch(self):
        result = self.decide(changes={"app/requirements.txt": (["httpx==0.28.1"], ["httpx==0.29.0"])})
        self.assertEqual(result["level"], "L1")

    def test_a_new_dependency_is_not_a_patch(self):
        result = self.decide(changes={"app/requirements.txt": ([], ["leftpad==1.0.0"])})
        self.assertEqual(result["level"], "L1")

    def test_each_missing_condition_falls_back_to_l1(self):
        for kwargs in ({"tier": "fix now"}, {"gates": None}, {"gates": {"verified": False}}, {"review": ""},
                       {"review": "REQUEST CHANGES"}, {"branch": "main"}):
            self.assertEqual(self.decide(**kwargs)["level"], "L1", kwargs)

    def test_the_policy_cap_wins(self):
        result = autonomy.decide(PATCH, "fix soon", VERIFIED, "APPROVE", "fix/x", dict(POLICY, max_level="L1"))
        self.assertEqual(result["level"], "L1")

    def test_review_needs_exactly_one_verdict_line(self):
        self.assertEqual(autonomy.review_verdict("ok\nREVIEW: APPROVE\n"), "APPROVE")
        self.assertEqual(autonomy.review_verdict("REVIEW: APPROVE\nREVIEW: REQUEST CHANGES\n"), "")
        self.assertEqual(autonomy.review_verdict("I would say REVIEW: APPROVE here"), "")

    def test_a_digest_refresh_is_only_the_digest(self):
        old = "BASE=python@sha256:" + "a" * 64
        new = "BASE=python@sha256:" + "b" * 64
        self.assertEqual(autonomy.class_problem("base-image-refresh", [old], [new]), "")
        self.assertTrue(autonomy.class_problem("base-image-refresh", [old], [new.replace("python", "evil")]))


if __name__ == "__main__":
    unittest.main()
