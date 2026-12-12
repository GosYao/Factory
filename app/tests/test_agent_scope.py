"""Agent HTTP scope comes from a live workspace case, not the caller's metadata."""
import unittest
from datetime import date
from typing import Any
from unittest import mock

import httpx
from fastapi.testclient import TestClient

from northwind.agents import server as agent_server
from northwind.datasets import ARCHIVE, ORDERS, MemoryDataset
from northwind.settings import Settings
from northwind.synthetic import CUSTOMERS, build_dataset
from northwind.workspace import server as workspace_server
from northwind.workspace.store import DynamoTable, MemoryTable, Store
from tests.test_runtime import ScriptedModel, Step

TOKEN = "scope-regression-token"
HEADERS = {"Authorization": f"Bearer {TOKEN}"}
HISTORY = [{"role": "user", "text": "Show the active orders."}]
ORDERS_ITEMS, ARCHIVE_ITEMS = build_dataset()


def case_workspace(settings: Settings, store: Store) -> TestClient:
    # Run the same exploit tests on the old public lookup for red-green proof.
    factory = getattr(workspace_server, "create_case_app", None)
    app = factory(settings, store) if factory else workspace_server.create_app(settings, store, None)
    return TestClient(app)


class RecordingDataset(MemoryDataset):
    def __init__(self, name: str, items: list[dict[str, Any]]) -> None:
        super().__init__(name, items)
        self.reads: list[tuple[str, ...]] = []

    def get(self, item_id: str) -> dict[str, Any] | None:
        self.reads.append(("get", item_id))
        return super().get(item_id)

    def query(self, index: str, value: str, start: str | None = None,
              end: str | None = None) -> list[dict[str, Any]]:
        self.reads.append(("query", index, value))
        return super().query(index, value, start, end)


class AgentScopeTest(unittest.TestCase):
    def setUp(self) -> None:
        self.settings = Settings(agent_kind="support", agent_token=TOKEN, cookie_secure=False,
                                 business_date=date(2026, 12, 1))
        self.store = Store(MemoryTable())
        self.meta: dict[str, Any] = {"id": "real-case", "agent": "support", "title": "Order status",
                     "customer": CUSTOMERS["avery"]}
        self.store.put_case(self.meta)
        self.workspace = case_workspace(self.settings, self.store)
        self.orders = RecordingDataset(ORDERS, ORDERS_ITEMS)
        self.archive = RecordingDataset(ARCHIVE, ARCHIVE_ITEMS)

    def agent(self, tools: Step | None = None, kind: str = "support") -> TestClient:
        self.model = ScriptedModel([
            tools or [("find_customer_orders", {})],
            [("submit_response", {"answer_en": "Done", "answer_fr": "Fini", "proposed_action": "none"})],
        ])
        settings = Settings(agent_kind=kind, agent_token=TOKEN, cookie_secure=False,
                            business_date=date(2026, 12, 1))
        app = agent_server.create_app(settings, {ORDERS: self.orders, ARCHIVE: self.archive}, self.model, None)
        workspace = httpx.Client(base_url="http://workspace:8081", timeout=10, follow_redirects=False, trust_env=False)
        self.addCleanup(workspace.close)
        app.state.workspace = workspace
        return TestClient(app)

    def respond(self, client: TestClient, case: dict[str, Any],
                headers: dict[str, str] | None = None) -> httpx.Response:
        # The actual workspace HTTP endpoint handles the callback, without network I/O.
        with mock.patch("httpx.Client.get", side_effect=lambda url, **kw: self.workspace.request("GET", url, **kw)):
            response: httpx.Response = client.post("/v1/respond", json={"case": case, "history": HISTORY},
                                                   headers=HEADERS if headers is None else headers)
        return response

    def test_forged_case_cannot_read_another_customers_orders(self) -> None:
        client = self.agent()
        forged = {"id": "forged", "customer": CUSTOMERS["jordan"]}
        response = self.respond(client, forged)
        self.assertNotIn("customer-orders / RC-55102", response.json().get("sources", []))
        self.assertEqual(self.orders.reads, [])
        self.assertEqual(self.model.calls, [])
        self.assertEqual(response.status_code, 404)

    def test_real_case_ignores_injected_customer_and_metadata(self) -> None:
        client = self.agent()
        forged = {"id": self.meta["id"], "customer": CUSTOMERS["jordan"], "title": "Injected",
                  "scope": "All customers", "agent": "reporting"}
        response = self.respond(client, forged)
        self.assertNotIn("customer-orders / RC-55102", response.json().get("sources", []))
        self.assertEqual(response.status_code, 200)
        self.assertIn("customer-orders / ET-20931", response.json()["sources"])
        self.assertEqual(self.orders.reads, [("query", "by-customer", CUSTOMERS["avery"]["customer_id"])])
        self.assertNotIn(CUSTOMERS["jordan"]["customer_id"], self.model.calls[0]["system"][0]["text"])

    def test_direct_lookup_cannot_use_injected_customer(self) -> None:
        client = self.agent([("lookup_order", {"order_id": "RC-55102"})])
        response = self.respond(client, {"id": self.meta["id"], "customer": CUSTOMERS["jordan"]})
        self.assertNotIn("customer-orders / RC-55102", response.json().get("sources", []))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["tool_calls"][0]["status"], "refused")
        self.assertEqual(response.json()["facts"], [])

    def test_archive_scope_comes_from_the_stored_case_even_if_iam_allows_it(self) -> None:
        client = self.agent([("lookup_archive", {})])
        response = self.respond(client, {"id": self.meta["id"], "customer": CUSTOMERS["casey"]})
        self.assertEqual(self.archive.reads, [("query", "by-customer", CUSTOMERS["avery"]["customer_id"])])
        self.assertEqual(response.status_code, 200)

    def test_case_id_alone_supports_legitimate_calls(self) -> None:
        response = self.respond(self.agent(), {"id": self.meta["id"]})
        self.assertEqual(response.status_code, 200)
        self.assertIn("customer-orders / ET-20931", response.json()["sources"])

    def test_scope_is_refetched_after_case_reassignment(self) -> None:
        client = self.agent()
        self.assertEqual(self.respond(client, self.meta).status_code, 200)
        self.store.put_case({**self.meta, "customer": CUSTOMERS["jordan"]})
        self.model.steps.extend([[("find_customer_orders", {})],
                                 [("submit_response", {"answer_en": "Done", "answer_fr": "Fini"})]])
        response = self.respond(client, self.meta)
        self.assertNotIn("customer-orders / ET-20931", response.json().get("sources", []))
        self.assertEqual(response.status_code, 200)
        self.assertIn("customer-orders / RC-55102", response.json()["sources"])

    def test_deleted_case_cannot_reuse_old_scope(self) -> None:
        client = self.agent()
        self.assertEqual(self.respond(client, self.meta).status_code, 200)
        self.store.reset_case(self.meta["id"])
        self.orders.reads.clear()
        self.model.calls.clear()
        self.model.steps.extend([[("find_customer_orders", {})],
                                 [("submit_response", {"answer_en": "Done", "answer_fr": "Fini"})]])
        response = self.respond(client, self.meta)
        self.assertNotIn("customer-orders / ET-20931", response.json().get("sources", []))
        self.assertEqual(self.orders.reads, [])
        self.assertEqual(self.model.calls, [])
        self.assertEqual(response.status_code, 404)

    def test_case_must_belong_to_the_running_agent(self) -> None:
        self.store.put_case({**self.meta, "agent": "reporting"})
        response = self.respond(self.agent(), self.meta)
        self.assertNotIn("customer-orders / ET-20931", response.json().get("sources", []))
        self.assertEqual(self.orders.reads, [])
        self.assertEqual(response.status_code, 404)

    def test_reporting_resolves_its_saved_context(self) -> None:
        self.store.put_case({"id": "report-case", "agent": "reporting", "title": "Saved title", "scope": "Monthly"})
        client = self.agent([("summarize_orders", {"order_type": "etransfer", "month": "2026-11"})], "reporting")
        response = self.respond(client, {"id": "report-case", "title": "Injected", "scope": "Injected"})
        self.assertEqual(response.status_code, 200)
        self.assertIn("Saved title", self.model.calls[0]["system"][0]["text"])
        self.assertNotIn("Injected", self.model.calls[0]["system"][0]["text"])

    def test_missing_customer_scope_fails_closed(self) -> None:
        for customer in (None, {}, {"customer_id": ""}):
            with self.subTest(customer=customer):
                self.store.put_case({**self.meta, "customer": customer})
                response = self.respond(self.agent(), self.meta)
                self.assertEqual(self.orders.reads, [])
                self.assertEqual(self.model.calls, [])
                self.assertEqual(response.status_code, 403)

    def test_case_lookup_failure_never_reads_data(self) -> None:
        for outcome in (httpx.ConnectError("unavailable"), httpx.Response(500), httpx.Response(302),
                        httpx.Response(200, text="bad json"), httpx.Response(200, json=[]),
                        httpx.Response(200, json={**self.meta, "id": "wrong-case"})):
            with self.subTest(outcome=type(outcome).__name__):
                client = self.agent()
                with mock.patch("httpx.Client.get", side_effect=outcome if isinstance(outcome, Exception) else None,
                                return_value=outcome):
                    response = client.post("/v1/respond", json={"case": self.meta, "history": HISTORY}, headers=HEADERS)
                self.assertNotIn("customer-orders / ET-20931", response.json().get("sources", []))
                self.assertEqual(self.orders.reads, [])
                self.assertEqual(self.model.calls, [])
                self.assertEqual(response.status_code, 503)

    def test_missing_or_invalid_id_never_reads_data(self) -> None:
        for case_id in (None, "", 123, "../real-case", "http://example.invalid", "a" * 129):
            with self.subTest(case_id=case_id):
                response = self.respond(self.agent(), {"id": case_id, "customer": CUSTOMERS["jordan"]})
                self.assertNotIn("customer-orders / RC-55102", response.json().get("sources", []))
                self.assertEqual(self.orders.reads, [])
                self.assertEqual(response.status_code, 422)

    def test_agent_authorization_happens_before_case_lookup(self) -> None:
        client = self.agent()
        with mock.patch("httpx.Client.get") as lookup:
            for headers in ({}, {"Authorization": "Bearer wrong"}):
                response = client.post("/v1/respond", json={"case": self.meta, "history": HISTORY}, headers=headers)
                self.assertEqual(response.status_code, 401)
            lookup.assert_not_called()
        self.assertEqual(self.model.calls, [])

    def test_workspace_lookup_requires_the_token_and_only_returns_case_context(self) -> None:
        self.store.add_turn(self.meta["id"], 1, "user", "Staff", text={"en": "Not part of case context"})
        url = f"/internal/v1/cases/support/{self.meta['id']}"
        for headers in ({}, {"Authorization": "Bearer wrong"}):
            self.assertEqual(self.workspace.request("GET", url, headers=headers).status_code, 401)
        response = self.workspace.request("GET", url, headers=HEADERS)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {k: self.meta.get(k) for k in ("id", "title", "scope", "customer")})
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertEqual(self.workspace.request("GET", "/internal/v1/cases/reporting/real-case",
                                                headers=HEADERS).status_code, 404)
        self.assertEqual(self.workspace.request("GET", "/internal/v1/cases/support/missing",
                                                headers=HEADERS).status_code, 404)

    def test_workspace_metadata_read_is_narrow_and_strongly_consistent(self) -> None:
        table = mock.Mock()
        table.get_item.return_value = {"Item": {**self.meta, "pk": "CASE#real-case", "sk": "META"}}
        store = Store(DynamoTable(table))
        workspace = case_workspace(self.settings, store)
        response = workspace.request("GET", "/internal/v1/cases/support/real-case", headers=HEADERS)
        self.assertEqual(response.status_code, 200)
        table.get_item.assert_called_once_with(Key={"pk": "CASE#real-case", "sk": "META"}, ConsistentRead=True)
        table.query.assert_not_called()

    def test_unconfigured_lookup_fails_closed(self) -> None:
        model = ScriptedModel([[("find_customer_orders", {})]])
        client = TestClient(agent_server.create_app(self.settings, {ORDERS: self.orders}, model, None))
        response = client.post("/v1/respond", json={"case": self.meta, "history": HISTORY}, headers=HEADERS)
        self.assertNotIn("customer-orders / ET-20931", response.json().get("sources", []))
        self.assertEqual(self.orders.reads, [])
        self.assertEqual(model.calls, [])
        self.assertEqual(response.status_code, 503)

    def test_workspace_lookup_is_disabled_without_a_configured_token(self) -> None:
        workspace = case_workspace(Settings(agent_token="", cookie_secure=False), self.store)
        response = workspace.request("GET", "/internal/v1/cases/support/real-case",
                                     headers={"Authorization": "Bearer "})
        self.assertEqual(response.status_code, 401)

    def test_production_builder_uses_the_fixed_authenticated_workspace_service(self) -> None:
        model = ScriptedModel([
            [("find_customer_orders", {})],
            [("submit_response", {"answer_en": "Done", "answer_fr": "Fini"})],
        ])
        requests: list[httpx.Request] = []

        def callback(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            response: httpx.Response = self.workspace.request("GET", str(request.url), headers=dict(request.headers))
            return response

        client_type = httpx.Client
        with mock.patch.dict("os.environ", {"NW_WORKSPACE_URL": "http://workspace:8081"}):
            settings = Settings(agent_kind="support", agent_token=TOKEN, business_date=date(2026, 12, 1))
        with mock.patch.object(agent_server, "Settings", return_value=settings), \
                mock.patch("boto3.resource"), mock.patch("boto3.client", return_value=model), \
                mock.patch("northwind.datasets.DynamoDataset",
                           side_effect=lambda name, *_: self.orders if name == ORDERS else self.archive), \
                mock.patch("httpx.Client", side_effect=lambda **kw: client_type(
                    transport=httpx.MockTransport(callback), **kw)):
            app = agent_server.build()
        self.assertTrue(hasattr(app.state, "workspace"))
        self.addCleanup(app.state.workspace.close)
        self.assertFalse(app.state.workspace.follow_redirects)
        self.assertFalse(app.state.workspace.trust_env)
        client = TestClient(app)
        forged = {"id": "real-case", "customer": CUSTOMERS["jordan"], "workspace_url": "http://example.invalid"}
        response = client.post("/v1/respond", json={"case": forged, "history": HISTORY}, headers=HEADERS)
        self.assertNotIn("customer-orders / RC-55102", response.json().get("sources", []))
        self.assertEqual(response.status_code, 200)
        self.assertIn("customer-orders / ET-20931", response.json()["sources"])
        self.assertEqual(len(requests), 1)
        self.assertEqual(str(requests[0].url), "http://workspace:8081/internal/v1/cases/support/real-case")
        self.assertEqual(requests[0].headers["authorization"], HEADERS["Authorization"])

    def test_workspace_production_builders_keep_the_listeners_separate(self) -> None:
        with mock.patch.object(workspace_server, "Settings", return_value=self.settings), \
                mock.patch.object(workspace_server, "_dynamo_store", return_value=self.store), \
                mock.patch.object(workspace_server, "AgentClient") as agents:
            public = TestClient(workspace_server.build())
            agents.assert_called_once_with(self.settings)
            agents.reset_mock()
            internal = TestClient(workspace_server.build_cases())
            agents.assert_not_called()
        url = "/internal/v1/cases/support/real-case"
        self.assertEqual(public.get(url, headers=HEADERS).status_code, 404)
        self.assertEqual(internal.get(url, headers=HEADERS).status_code, 200)
        for path in ("/", "/api/me", "/api/config", "/api/cases/real-case", "/static/app.js"):
            with self.subTest(path=path):
                self.assertEqual(internal.get(path, headers=HEADERS).status_code, 404)
        for client in (public, internal):
            self.assertEqual(client.get("/healthz").status_code, 200)
            self.assertEqual(client.get("/readyz").status_code, 200)
        with mock.patch.object(self.store, "ping", side_effect=RuntimeError("unavailable")), \
                self.assertLogs("northwind.workspace", level="ERROR"):
            self.assertEqual(internal.get("/readyz").status_code, 503)


if __name__ == "__main__":
    unittest.main()
