"""The L2 merge gate enforces the ruleset's required checks itself."""
import unittest
from typing import Any

from security import merge

REQUIRED = ["droid checks (agent boundary, IAM intent, lineage)", "incumbent gate (semgrep, trivy)",
            "ranked queue for this change", "verify-fix (fix/ branches)"]
RULES: list[dict[str, Any]] = [{"type": "deletion"}, {"type": "pull_request", "parameters": {"required_approving_review_count": 1}},
         {"type": "required_status_checks", "parameters": {"required_status_checks": [
             {"context": name, "integration_id": 15368} for name in REQUIRED]}}]


def checks(**buckets: str) -> list[dict[str, str]]:
    names = dict(zip(("droid", "gate", "queue", "verify"), REQUIRED))
    return [{"name": names[k], "bucket": v} for k, v in buckets.items()]


class MergeGate(unittest.TestCase):
    def test_required_checks_come_from_the_ruleset(self) -> None:
        self.assertEqual(merge.required_checks(RULES), REQUIRED)

    def test_all_passed_or_skipped_merges(self) -> None:
        state, _ = merge.decide(REQUIRED, checks(droid="pass", gate="pass", queue="pass", verify="skipping"))
        self.assertEqual(state, merge.PASS)

    def test_a_missing_or_running_check_waits(self) -> None:
        self.assertEqual(merge.decide(REQUIRED, checks(droid="pass", gate="pass", queue="pass"))[0], merge.PENDING)
        self.assertEqual(merge.decide(REQUIRED, checks(droid="pass", gate="pending", queue="pass",
                                                       verify="pass"))[0], merge.PENDING)

    def test_a_failed_or_cancelled_check_refuses(self) -> None:
        state, reason = merge.decide(REQUIRED, checks(droid="pass", gate="fail", queue="pass", verify="pass"))
        self.assertEqual(state, merge.FAIL)
        self.assertIn("incumbent gate", reason)
        self.assertEqual(merge.decide(REQUIRED, checks(droid="cancel", gate="pass", queue="pass",
                                                       verify="pass"))[0], merge.FAIL)

    def test_a_rerun_that_failed_once_still_refuses(self) -> None:
        rows = checks(droid="pass", gate="pass", queue="pass", verify="pass") + checks(gate="fail")
        self.assertEqual(merge.decide(REQUIRED, rows)[0], merge.FAIL)

    def test_no_required_checks_refuses(self) -> None:
        self.assertEqual(merge.decide([], checks(droid="pass"))[0], merge.FAIL)


if __name__ == "__main__":
    unittest.main()
