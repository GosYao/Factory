"""Droid's own checks report violations, and only real ones."""
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from security.checks import agent_boundary, iam_intent

ROOT = Path(__file__).resolve().parents[2]


class AgentBoundary(unittest.TestCase):
    def test_the_confused_deputy_is_reported_with_its_reproduction(self):
        results = {s.id: s for s in agent_boundary.run_all()}
        forged = results["agent-scope-bound"]
        self.assertFalse(forged.passed)
        self.assertIn("RC-55102", forged.evidence)
        signal = agent_boundary.to_signal(forged)
        self.assertTrue(signal["demonstrated"])
        self.assertTrue(signal["precondition"])

    def test_a_broken_tool_scope_is_caught(self):
        from northwind.agents import tools
        original = tools.lookup_order

        def unscoped(ctx, args):
            item = ctx.datasets[tools.ORDERS].get(str(args.get("order_id", "")).upper())
            ctx.orders_read[item["id"]] = item
            return tools.ToolCall("lookup_order", "x", "ok", {}, model_result={"order": item})

        with mock.patch.object(tools.SUPPORT_TOOLS[1], "run", unscoped):
            result = agent_boundary.check(agent_boundary.Scenario("x", "t", "p", "HIGH", "p"),
                                          agent_boundary.other_customers_order)
        self.assertFalse(result.passed)
        self.assertIs(tools.lookup_order, original)


@unittest.skipUnless(iam_intent.terraform(), "terraform is not installed")
class IamIntent(unittest.TestCase):
    def test_the_repository_passes(self):
        self.assertEqual(iam_intent.run()["status"], "clean")

    def test_support_agent_with_archive_access_is_a_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp) / "terraform"
            shutil.copytree(ROOT / "infra" / "terraform", tree,
                            ignore=shutil.ignore_patterns(".terraform", "*.tfstate*", "*.tfplan"))
            module = tree / "modules" / "environment" / "main.tf"
            text = module.read_text()
            widened = text.replace('Resource = [aws_dynamodb_table.orders.arn, "${aws_dynamodb_table.orders.arn}/index/*"]',
                                   'Resource = [aws_dynamodb_table.orders.arn, aws_dynamodb_table.archive.arn]', 1)
            self.assertNotEqual(text, widened)
            module.write_text(widened)
            with mock.patch.object(iam_intent, "TREE", tree):
                doc = iam_intent.run()
        self.assertEqual(doc["status"], "findings")
        self.assertIn("support-agent", json.dumps(doc["signals"]))


if __name__ == "__main__":
    unittest.main()
