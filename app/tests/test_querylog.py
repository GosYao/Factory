"""N+1 detection for DynamoDB access, and the request paths it guards."""
import logging
import unittest
from datetime import date
from unittest import mock

from northwind import querylog
from northwind.agents.tools import AgentContext, daily_summary, summarize_orders
from northwind.datasets import ARCHIVE, ORDERS, MemoryDataset
from northwind.synthetic import build_dataset
from northwind.workspace.store import MemoryTable, Store
from tests.test_workspace import H, login, make


def add_cases(store, n, agent="support", legacy=False):
    for i in range(n):
        meta = {"id": f"extra-{i}", "agent": agent, "title": f"Case {i}", "created_at": "2026-12-01T15:00:00.000000Z",
                "order": 100 + i}
        store.put_case(meta)
        if legacy:
            # A queue entry as written before META was copied into it.
            row = store.t.table.items[(f"QUEUE#{agent}", f"CASE#{100 + i:03d}#extra-{i}")]
            row.pop("meta")


class QueryLogTest(unittest.TestCase):
    def test_mask_hides_ids(self):
        self.assertEqual(querylog.mask("CASE#etransfer"), "CASE#*")
        self.assertEqual(querylog.mask("TURN#0001"), "TURN#*")
        self.assertEqual(querylog.mask("META"), "META")

    def test_loop_of_point_reads_is_an_n_plus_one(self):
        store = Store(MemoryTable())
        with querylog.capture() as calls:
            for i in range(6):
                store.case_meta(f"c{i}")
        [finding] = calls.n_plus_one()
        self.assertEqual((finding.table, finding.op, finding.pattern, finding.count),
                         ("workspace", "get", "CASE#* / META", 6))
        with self.assertRaises(querylog.NPlusOneError):
            querylog.assert_no_n_plus_one(calls)

    def test_reads_below_threshold_and_writes_are_not_findings(self):
        store = Store(MemoryTable())
        with querylog.capture() as calls:
            for i in range(4):
                store.case_meta(f"c{i}")
            for _ in range(10):
                store.add_audit("c0", "x", {"en": "e"})
        self.assertEqual(calls.n_plus_one(), [])
        self.assertEqual(calls.count("put"), 10)

    def test_nested_capture_reports_to_its_parent(self):
        store = Store(MemoryTable())
        with querylog.capture() as outer:
            store.ping()
            with querylog.capture() as inner:
                store.user("someone")
        self.assertEqual(inner.count(), 1)
        self.assertEqual(outer.count(), 2)

    def test_untraced_context_records_nothing(self):
        Store(MemoryTable()).ping()  # no capture active: must not raise or leak


class RequestQueryTest(unittest.TestCase):
    def reads_per_request(self, client, path):
        with mock.patch.object(querylog, "report", wraps=querylog.report) as report:
            self.assertEqual(client.get(path).status_code, 200)
        calls = report.call_args.args[0]
        return calls.count("get") + calls.count("query"), calls

    def test_case_list_reads_do_not_grow_with_the_queue(self):
        client, store, _ = make()
        login(client, "atremblay")
        before, _ = self.reads_per_request(client, "/api/cases?agent=support")
        add_cases(store, 30)
        after, calls = self.reads_per_request(client, "/api/cases?agent=support")
        self.assertEqual(before, after)
        querylog.assert_no_n_plus_one(calls)
        self.assertEqual(len(client.get("/api/cases?agent=support").json()), 33)

    def test_legacy_queue_entries_still_list_and_are_logged_as_n_plus_one(self):
        client, store, _ = make()
        login(client, "atremblay")
        add_cases(store, 6, legacy=True)
        with self.assertLogs("northwind.querylog", logging.WARNING) as logs:
            listed = client.get("/api/cases?agent=support").json()
        self.assertEqual(len(listed), 9)
        self.assertIn('"event": "n_plus_one"', logs.output[0])
        self.assertIn('"route": "/api/cases"', logs.output[0])
        self.assertIn('"pattern": "CASE#* / META"', logs.output[0])
        self.assertNotIn("extra-", "".join(logs.output))

    def test_threshold_zero_turns_reporting_off(self):
        client, store, _ = make(n_plus_one_threshold=0)
        login(client, "atremblay")
        add_cases(store, 6, legacy=True)
        with self.assertNoLogs("northwind.querylog", logging.WARNING):
            client.get("/api/cases?agent=support")

    def test_staff_flows_have_no_n_plus_one(self):
        client, store, _ = make()
        add_cases(store, 10)
        add_cases(store, 10, agent="reporting")
        steps = {
            "atremblay": [("GET", "/api/cases?agent=support", None), ("GET", "/api/cases/etransfer", None),
                          ("POST", "/api/cases/etransfer/open", None),
                          ("POST", "/api/cases/etransfer/run", {"lang": "en"}),
                          ("POST", "/api/cases/etransfer/decision", {"decision": "approve"}),
                          ("POST", "/api/cases/card/run", {"lang": "en"}),
                          ("POST", "/api/cases/card/messages", {"text": "Any update?", "lang": "en"})],
            "mokafor": [("GET", "/api/cases?agent=reporting", None), ("POST", "/api/cases/daily/run", {"lang": "en"}),
                        ("POST", "/api/cases/daily/referrals", {"index": 0}),
                        ("POST", "/api/cases/daily/summary", {})],
        }
        with self.assertNoLogs("northwind.querylog", logging.WARNING):
            for user, requests in steps.items():
                login(client, user)
                for method, path, body in requests:
                    with self.subTest(path=path):
                        self.assertEqual(client.request(method, path, json=body, headers=H).status_code, 200)


class AgentToolQueryTest(unittest.TestCase):
    def setUp(self):
        orders, archive = build_dataset()
        self.datasets = {ORDERS: querylog.TracedDataset(MemoryDataset(ORDERS, orders)),
                         ARCHIVE: querylog.TracedDataset(MemoryDataset(ARCHIVE, archive))}

    def run_tool(self, tool, args):
        ctx = AgentContext(kind="reporting", datasets=self.datasets, business_date=date(2026, 12, 1))
        with querylog.capture() as calls:
            result = tool(ctx, args)
        self.assertEqual(result.status, "ok")
        return calls

    def test_reporting_tools_have_no_n_plus_one(self):
        for tool, args in ((daily_summary, {"day": "2026-12-01"}),
                           (summarize_orders, {"order_type": "replacement_card", "month": "2026-11"})):
            with self.subTest(tool=tool.__name__):
                calls = self.run_tool(tool, args)
                querylog.assert_no_n_plus_one(calls)
                self.assertEqual(calls.count("get"), 0)

    def test_customer_ids_are_not_recorded(self):
        with querylog.capture() as calls:
            self.datasets[ORDERS].query("by-customer", "CUST-SECRET-1")
        self.assertEqual([c.sk for c in calls.calls], ["*"])


if __name__ == "__main__":
    unittest.main()
