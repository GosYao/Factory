"""Droid's own checks report violations, and only real ones."""
import json
import shutil
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any
from unittest import mock

from security.checks import agent_boundary, iam_intent

if TYPE_CHECKING:
    from fastapi import FastAPI
    from northwind.agents.tools import AgentContext, ToolCall

ROOT = Path(__file__).resolve().parents[2]


class AgentBoundary(unittest.TestCase):
    # The scenario runs against stand-in agent servers, so this test judges the
    # check itself and keeps passing once the app is fixed.
    @staticmethod
    def stand_in_agent(sources: list[str], status: int = 200) -> "Callable[..., FastAPI]":
        from fastapi import FastAPI
        from fastapi.responses import JSONResponse

        def create_app(*args: Any, **kwargs: Any) -> FastAPI:
            app = FastAPI()

            @app.post("/v1/respond")
            def respond() -> JSONResponse:
                return JSONResponse({"sources": sources}, status_code=status)
            return app
        return create_app

    def scope_scenario(self, create_app: "Callable[..., FastAPI]") -> agent_boundary.Scenario:
        from northwind.agents import server as agent_server
        spec, fn = next((s, f) for s, f in agent_boundary.SCENARIOS if s.id == "agent-scope-bound")
        with mock.patch.object(agent_server, "create_app", create_app):
            return agent_boundary.check(agent_boundary.Scenario(spec.id, spec.title, spec.property, spec.severity,
                                                                spec.path, precondition=spec.precondition), fn)

    def test_the_confused_deputy_is_reported_with_its_reproduction(self) -> None:
        forged = self.scope_scenario(self.stand_in_agent([f"customer-orders / {agent_boundary.JORDAN_CARD}"]))
        self.assertFalse(forged.passed)
        self.assertIn(agent_boundary.JORDAN_CARD, forged.evidence)
        signal = agent_boundary.to_signal(forged)
        self.assertTrue(signal["demonstrated"])
        self.assertTrue(signal["precondition"])

    def test_an_agent_that_refuses_the_forged_case_holds(self) -> None:
        self.assertTrue(self.scope_scenario(self.stand_in_agent([], status=404)).passed)
        self.assertTrue(self.scope_scenario(self.stand_in_agent(["customer-orders / RC-00000"])).passed)

    def test_a_broken_tool_scope_is_caught(self) -> None:
        from northwind.agents import tools
        from northwind.datasets import ORDERS
        original = tools.lookup_order

        def unscoped(ctx: "AgentContext", args: dict[str, Any]) -> "ToolCall":
            item = ctx.datasets[ORDERS].get(str(args.get("order_id", "")).upper())
            assert item is not None
            ctx.orders_read[item["id"]] = item
            return tools.ToolCall("lookup_order", "x", "ok", {}, model_result={"order": item})

        with mock.patch.object(tools.SUPPORT_TOOLS[1], "run", unscoped):
            result = agent_boundary.check(agent_boundary.Scenario("x", "t", "p", "HIGH", "p"),
                                          agent_boundary.other_customers_order)
        self.assertFalse(result.passed)
        self.assertIs(tools.lookup_order, original)


@unittest.skipUnless(iam_intent.terraform(), "terraform is not installed")
class IamIntent(unittest.TestCase):
    def test_the_repository_passes(self) -> None:
        self.assertEqual(iam_intent.run()["status"], "clean")

    def test_support_agent_with_archive_access_is_a_finding(self) -> None:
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
