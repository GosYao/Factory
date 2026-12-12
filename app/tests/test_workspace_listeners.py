"""Exercise the CLI listeners over HTTP, with synthetic in-memory case storage."""
import multiprocessing
import socket
import unittest
from datetime import date
from multiprocessing.process import BaseProcess
from multiprocessing.synchronize import Event
from typing import ClassVar
from unittest import mock

import httpx
from fastapi.testclient import TestClient

from northwind.agents import server as agent_server
from northwind.datasets import ARCHIVE, ORDERS
from northwind.settings import Settings
from northwind.synthetic import CUSTOMERS
from northwind.workspace import server as workspace_server
from northwind.workspace.store import MemoryTable, Store
from tests.test_agent_scope import ARCHIVE_ITEMS, HEADERS, HISTORY, ORDERS_ITEMS, TOKEN, RecordingDataset
from tests.test_runtime import ScriptedModel


def serve_workspace(role: str, port: int, ready: Event) -> None:
    import uvicorn
    from northwind.__main__ import main

    store = Store(MemoryTable())
    store.put_case({"id": "real-case", "agent": "support", "title": "Order status",
                    "customer": CUSTOMERS["avery"]})
    settings = Settings(agent_token=TOKEN, cookie_secure=False)
    startup = uvicorn.Server.startup

    async def notify_startup(server: uvicorn.Server, sockets: list[socket.socket] | None = None) -> None:
        await startup(server, sockets=sockets)
        ready.set()

    with mock.patch("sys.argv", ["northwind", role, "--host", "127.0.0.1", "--port", str(port)]), \
            mock.patch.object(workspace_server, "Settings", return_value=settings), \
            mock.patch.object(workspace_server, "_dynamo_store", return_value=store), \
            mock.patch.object(workspace_server, "AgentClient", return_value=None), \
            mock.patch.object(uvicorn.Server, "startup", notify_startup):
        main()


class WorkspaceListenersTest(unittest.TestCase):
    processes: ClassVar[list[BaseProcess]]
    urls: ClassVar[dict[str, str]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.processes = []
        cls.addClassCleanup(cls.stop_listeners)
        ctx = multiprocessing.get_context("spawn")
        cls.urls = {}
        for role in ("workspace", "workspace-cases"):
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            ready = ctx.Event()
            process = ctx.Process(target=serve_workspace, args=(role, port, ready))
            process.start()
            cls.processes.append(process)
            if not ready.wait(timeout=15):
                raise RuntimeError(f"{role} did not start")
            cls.urls[role] = f"http://127.0.0.1:{port}"

    @classmethod
    def stop_listeners(cls) -> None:
        for process in cls.processes:
            if process.is_alive():
                process.terminate()
            process.join(timeout=5)
            if process.is_alive():
                process.kill()
                process.join(timeout=5)
            process.close()

    def test_public_http_does_not_resolve_cases_even_with_the_agent_token(self) -> None:
        with httpx.Client(base_url=self.urls["workspace"], trust_env=False, timeout=5) as client:
            response = client.get("/internal/v1/cases/support/real-case", headers=HEADERS)
            self.assertNotIn("customer", response.json())
            self.assertEqual(response.status_code, 404)
            self.assertEqual(client.get("/healthz").status_code, 200)
            self.assertEqual(client.get("/readyz").status_code, 200)
            self.assertEqual(client.get("/api/me").status_code, 401)

    def test_internal_http_only_serves_authenticated_case_lookup(self) -> None:
        with httpx.Client(base_url=self.urls["workspace-cases"], trust_env=False, timeout=5) as client:
            url = "/internal/v1/cases/support/real-case"
            for headers in ({}, {"Authorization": "Bearer wrong"}):
                self.assertEqual(client.get(url, headers=headers).status_code, 401)
            response = client.get(url, headers=HEADERS)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()["customer"], CUSTOMERS["avery"])
            self.assertEqual(response.headers["cache-control"], "no-store")
            self.assertEqual(client.get("/internal/v1/cases/reporting/real-case", headers=HEADERS).status_code, 404)
            self.assertEqual(client.get("/api/me", headers=HEADERS).status_code, 404)
            self.assertEqual(client.get("/").status_code, 404)
            self.assertEqual(client.get("/readyz").status_code, 200)

    def test_agent_http_reads_only_scope_resolved_over_the_internal_listener(self) -> None:
        orders = RecordingDataset(ORDERS, ORDERS_ITEMS)
        archive = RecordingDataset(ARCHIVE, ARCHIVE_ITEMS)
        model = ScriptedModel([
            [("find_customer_orders", {})],
            [("submit_response", {"answer_en": "Done", "answer_fr": "Fini", "proposed_action": "none"})],
        ])
        settings = Settings(agent_kind="support", agent_token=TOKEN, business_date=date(2026, 12, 1))
        with httpx.Client(base_url=self.urls["workspace-cases"], follow_redirects=False,
                          trust_env=False, timeout=5) as workspace:
            agent = TestClient(agent_server.create_app(settings, {ORDERS: orders, ARCHIVE: archive},
                                                       model, None, workspace))
            response = agent.post("/v1/respond", headers=HEADERS,
                                  json={"case": {"id": "forged", "customer": CUSTOMERS["jordan"]},
                                        "history": HISTORY})
            self.assertNotIn("customer-orders / RC-55102", response.json().get("sources", []))
            self.assertEqual(orders.reads, [])
            self.assertEqual(model.calls, [])
            self.assertEqual(response.status_code, 404)
            response = agent.post("/v1/respond", headers=HEADERS,
                                  json={"case": {"id": "real-case", "customer": CUSTOMERS["jordan"]},
                                        "history": HISTORY})
            self.assertNotIn("customer-orders / RC-55102", response.json().get("sources", []))
            self.assertEqual(response.status_code, 200)
            self.assertIn("customer-orders / ET-20931", response.json()["sources"])
            self.assertEqual(orders.reads, [("query", "by-customer", CUSTOMERS["avery"]["customer_id"])])
            self.assertEqual(archive.reads, [])


if __name__ == "__main__":
    unittest.main()
