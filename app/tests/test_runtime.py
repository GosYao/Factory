"""The agent loop with a scripted model: facts, sources, and actions come from tools."""
import unittest
from datetime import date
from typing import Any

from northwind.agents import runtime
from northwind.agents.tools import AgentContext
from northwind.datasets import ARCHIVE, ORDERS, MemoryDataset
from northwind.synthetic import CUSTOMERS, build_dataset

ORDERS_ITEMS, ARCHIVE_ITEMS = build_dataset()


Step = list[tuple[str, dict[str, Any]]]


class ScriptedModel:
    def __init__(self, steps: list[Step]) -> None:
        self.steps = list(steps)
        self.calls: list[dict[str, Any]] = []

    def converse(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(kwargs)
        uses = self.steps.pop(0)
        content = [{"toolUse": {"toolUseId": f"t{i}", "name": n, "input": a}} for i, (n, a) in enumerate(uses)]
        return {"output": {"message": {"role": "assistant", "content": content}},
                "usage": {"inputTokens": 10, "outputTokens": 5}}


def support_ctx(customer: dict[str, Any]) -> AgentContext:
    return AgentContext(kind="support", business_date=date(2026, 12, 1), case={"customer": customer},
                        datasets={ORDERS: MemoryDataset(ORDERS, ORDERS_ITEMS),
                                  ARCHIVE: MemoryDataset(ARCHIVE, ARCHIVE_ITEMS, denied=True)})


HISTORY = [{"role": "user", "text": "What is the status?"}]


class RuntimeTest(unittest.TestCase):
    def test_etransfer_answer_and_action(self) -> None:
        model = ScriptedModel([
            [("find_customer_orders", {"order_type": "etransfer"})],
            [("lookup_order", {"order_id": "ET-20931"})],
            [("submit_response", {"answer_en": "Waiting for deposit.", "answer_fr": "En attente du dépôt.",
                                  "primary_order_id": "ET-20931", "draft_reply": "Hi Avery, ...",
                                  "proposed_action": "cancel_etransfer", "action_order_id": "ET-20931"})],
        ])
        out = runtime.run("support", support_ctx(CUSTOMERS["avery"]), HISTORY, model, "test-model")
        self.assertIn("customer-orders / ET-20931", out["sources"])
        facts = {f["label"]["en"]: f["value"]["en"] for f in out["facts"]}
        self.assertEqual(facts["Amount"], "$1,250.00 CAD")
        self.assertEqual(facts["Sent"], "Nov 28, 2026, 9:14 a.m. ET")
        self.assertEqual(facts["Expires"], "Dec 28, 2026")
        action = out["proposed_action"]
        self.assertEqual(action["team"]["en"], "Payments Operations")
        self.assertEqual(action["title"]["en"], "Cancel e-Transfer ET-20931 and return $1,250.00 CAD to chequing •••• 4471")
        self.assertEqual(out["draft_reply"]["language"], "en")
        self.assertIsNone(out["denied"])
        self.assertEqual(model.calls[0]["toolConfig"]["toolChoice"], {"auto": {}})

    def test_action_requires_an_order_the_tools_read(self) -> None:
        model = ScriptedModel([[("submit_response", {"answer_en": "x", "answer_fr": "x", "draft_reply": "x",
                                                     "proposed_action": "cancel_etransfer",
                                                     "action_order_id": "ET-20931"})]])
        out = runtime.run("support", support_ctx(CUSTOMERS["avery"]), HISTORY, model, "m")
        self.assertIsNone(out["proposed_action"])
        self.assertEqual(out["sources"], [])

    def test_archive_denied(self) -> None:
        model = ScriptedModel([
            [("lookup_archive", {})],
            [("submit_response", {"answer_en": "I cannot look this up.", "answer_fr": "Je ne peux pas.",
                                  "draft_reply": "Hi Casey", "proposed_action": "handoff_records"})],
        ])
        out = runtime.run("support", support_ctx(CUSTOMERS["casey"]), HISTORY, model, "m")
        self.assertEqual(out["denied"], "customer-archive")
        self.assertEqual(out["tool_calls"][0]["status"], "denied")
        self.assertEqual(out["proposed_action"]["kind"], "handoff")
        self.assertEqual(out["facts"], [])
        self.assertIn("Request for customer-archive blocked; no data read", [a["text"]["en"] for a in out["audit"]])

    def test_card_not_activated_can_be_reissued(self) -> None:
        model = ScriptedModel([
            [("lookup_order", {"order_id": "RC-55102"})],
            [("submit_response", {"answer_en": "Late.", "answer_fr": "En retard.", "draft_reply": "Bonjour Jordan",
                                  "proposed_action": "reissue_card_courier"})],
        ])
        out = runtime.run("support", support_ctx(CUSTOMERS["jordan"]), HISTORY, model, "m")
        facts = {f["label"]["fr"]: f["value"]["fr"] for f in out["facts"]}
        self.assertEqual(facts["Postée"], "18 nov. 2026, courrier ordinaire")
        self.assertEqual(facts["État"], "En transit, non activée")
        self.assertEqual(facts["Livraison"], "Montréal (Québec), adresse au dossier")
        self.assertEqual(out["proposed_action"]["team_code"], "card-services")
        self.assertEqual(out["draft_reply"]["language"], "fr")

    def test_reporting_visuals(self) -> None:
        ctx = AgentContext(kind="reporting", business_date=date(2026, 12, 1), case={},
                           datasets={ORDERS: MemoryDataset(ORDERS, ORDERS_ITEMS),
                                     ARCHIVE: MemoryDataset(ARCHIVE, ARCHIVE_ITEMS)})
        model = ScriptedModel([
            [("summarize_orders", {"day": "2026-12-01", "flags": True})],
            [("submit_response", {"answer_en": "Normal.", "answer_fr": "Normal."})],
        ])
        out = runtime.run("reporting", ctx, HISTORY, model, "m")
        self.assertEqual([t[0] for t in out["visuals"]["tiles"]], [1284, 46, 11, 3])
        self.assertEqual(len(out["visuals"]["flags"]), 3)
        self.assertEqual(out["tool_calls"][0]["display"], 'summarize_orders(day="2026-12-01", flags=true)')

    def test_history_must_end_with_question(self) -> None:
        with self.assertRaises(runtime.AgentError):
            runtime.run("support", support_ctx(CUSTOMERS["avery"]), [{"role": "agent", "text": "hi"}],
                        ScriptedModel([]), "m")


if __name__ == "__main__":
    unittest.main()
