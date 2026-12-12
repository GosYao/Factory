"""The reporting tools compute the design's figures from the generated data."""
import unittest
from datetime import date
from typing import Any

from northwind.agents.tools import AgentContext, daily_summary, lookup_archive, lookup_order, summarize_orders
from northwind.datasets import ARCHIVE, ORDERS, Dataset, MemoryDataset
from northwind.synthetic import CUSTOMERS, build_dataset

ORDERS_ITEMS, ARCHIVE_ITEMS = build_dataset()


def ctx(kind: str = "reporting", archive_denied: bool = False, case: dict[str, Any] | None = None) -> AgentContext:
    datasets: dict[str, Dataset] = {ORDERS: MemoryDataset(ORDERS, ORDERS_ITEMS),
                ARCHIVE: MemoryDataset(ARCHIVE, ARCHIVE_ITEMS, denied=archive_denied)}
    return AgentContext(kind=kind, datasets=datasets, business_date=date(2026, 12, 1), case=case or {})


class ReportingFigures(unittest.TestCase):
    def test_late_cards_november(self) -> None:
        c = ctx()
        call = summarize_orders(c, {"order_type": "replacement_card", "month": "2026-11"})
        r = call.model_result
        self.assertEqual(r["total_orders"], 1412)
        self.assertEqual(r["late_orders"], 38)
        self.assertEqual(r["late_share_percent"], 2.7)
        self.assertEqual([b["late_orders"] for b in r["late_by_branch"]], [12, 9, 7, 6, 4])
        self.assertEqual(r["late_by_branch"][0]["transit"], "00218")
        self.assertEqual(sorted(call.sources), [ARCHIVE, ORDERS])
        self.assertEqual(c.visuals["bars"][1], ["Montréal, rue Sainte-Catherine", "00412", 9])

    def test_daily_summary(self) -> None:
        c = ctx()
        r = daily_summary(c, {"day": "2026-12-01", "flags": True}).model_result
        self.assertEqual(r["open_service_orders"], 1284)
        self.assertEqual(r["etransfers_pending_over_7_days"], 46)
        self.assertEqual(r["card_orders_past_7_business_days"], 11)
        self.assertEqual(sorted(f["ref"][-4:] for f in r["flags"]), ["3QF9", "7H2K", "9M4D"])
        self.assertEqual(r["flagged_for_review"], 3)
        vol = r["volumes"]["etransfer"]
        self.assertLess(abs(vol["on_day"] - vol["daily_average_prior_30_days"]), 30)

    def test_reporting_has_no_customer_names(self) -> None:
        c = ctx()
        r = daily_summary(c, {"day": "2026-12-01"}).model_result
        blob = str(r)
        for cust in CUSTOMERS.values():
            self.assertNotIn(cust["name"], blob)
            self.assertNotIn(cust["customer_id"], blob)

    def test_other_days_refused(self) -> None:
        r = daily_summary(ctx(), {"day": "2026-11-15"})
        self.assertEqual(r.status, "error")


class SupportTools(unittest.TestCase):
    def test_archive_denied_by_iam(self) -> None:
        c = ctx("support", archive_denied=True, case={"customer": CUSTOMERS["casey"]})
        call = lookup_archive(c, {})
        self.assertEqual(call.status, "denied")
        self.assertEqual(c.denied, {ARCHIVE})
        self.assertEqual(call.model_result["status"], "access_denied")

    def test_order_lookup_scoped_to_case_customer(self) -> None:
        c = ctx("support", archive_denied=True, case={"customer": CUSTOMERS["jordan"]})
        self.assertEqual(lookup_order(c, {"order_id": "ET-20931"}).status, "refused")
        ok = lookup_order(c, {"order_id": "rc-55102"})
        self.assertEqual(ok.status, "ok")
        order = ok.model_result["order"]
        self.assertEqual(order["business_days_since_mailed"], 9)
        self.assertNotIn("contact_hash", order)
        self.assertNotIn("delivery_address_id", order)


if __name__ == "__main__":
    unittest.main()
