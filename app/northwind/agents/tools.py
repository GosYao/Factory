"""Tools the agents can call.

Each tool reads through the agent's own AWS identity. The tool layer adds
one more rule on top of IAM for the support agent: it only returns records
for the customer on the open case. Every call is recorded by the server,
so the sources and tool calls shown to staff come from what actually ran,
not from the model's description of it.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from typing import Any, Callable

from .. import formatting as fmt
from ..datasets import ARCHIVE, ORDERS, AccessDenied, Dataset
from ..settings import TORONTO
from ..synthetic import BRANCHES

ORDER_TYPES = ["etransfer", "replacement_card", "cheque_book", "document_request"]
LATE_THRESHOLD_BUSINESS_DAYS = 7
PENDING_TRANSFER_DAYS = 7
NEAR_LIMIT_SHARE = 0.95


@dataclass
class ToolCall:
    name: str
    display: str
    status: str                      # ok | not_found | refused | denied | error
    summary: dict[str, Any]
    sources: list[str] = field(default_factory=list)
    audit: dict[str, Any] | None = None
    model_result: Any = None

    def public(self) -> dict[str, Any]:
        return {"name": self.name, "display": self.display, "status": self.status, "summary": self.summary}


@dataclass
class AgentContext:
    kind: str
    datasets: Mapping[str, Dataset]
    business_date: date
    case: dict[str, Any] = field(default_factory=dict)
    calls: list[ToolCall] = field(default_factory=list)
    orders_read: dict[str, dict[str, Any]] = field(default_factory=dict)
    denied: set[str] = field(default_factory=set)
    visuals: dict[str, Any] = field(default_factory=dict)

    @property
    def customer_id(self) -> str | None:
        return (self.case.get("customer") or {}).get("customer_id")


@dataclass
class Tool:
    name: str
    description: str
    schema: dict[str, Any]
    run: Callable[[AgentContext, dict[str, Any]], ToolCall]


def _items(n: int) -> dict[str, Any]:
    if n == 1:
        return {"en": "1 item read", "fr": "1 élément lu"}
    return {"en": f"{fmt.number(n, 'en')} items read", "fr": f"{fmt.number(n, 'fr')} éléments lus"}


def _denied_call(name: str, display: str, dataset: str, ctx: AgentContext) -> ToolCall:
    ctx.denied.add(dataset)
    return ToolCall(
        name=name, display=display, status="denied",
        summary={"en": "Blocked by IAM; no data read", "fr": "Bloqué par IAM; aucune donnée lue"},
        audit={"en": f"Request for {dataset} blocked; no data read",
               "fr": f"Demande visant {dataset} bloquée; aucune donnée lue"},
        model_result={"status": "access_denied", "dataset": dataset,
                      "message": f"AWS denied this agent's role access to {dataset}. No data was read."})


def _order_view(item: dict[str, Any], business_date: date) -> dict[str, Any]:
    """The fields the model may see for an order. No contact or address hashes."""
    keep = ["id", "type", "status", "created_at", "branch_transit", "amount_cents", "currency", "sent_at",
            "expires_on", "from_account_type", "from_account_masked", "recipient_masked", "ordered_on", "mailed_on",
            "delivered_on", "delivery_method", "activated", "deliver_city", "deliver_province", "card_masked",
            "document", "completed_at"]
    view = {k: item[k] for k in keep if k in item}
    if item.get("type") == "replacement_card":
        if item.get("mailed_on"):
            view["business_days_since_mailed"] = fmt.business_days_between(
                date.fromisoformat(item["mailed_on"]), business_date)
        view["business_days_since_ordered"] = fmt.business_days_between(
            date.fromisoformat(item["ordered_on"]), business_date)
        view["standard_delivery"] = "5 to 7 business days by regular mail; 2 business days by courier"
    if "amount_cents" in view:
        view["amount"] = fmt.bilingual_money(view["amount_cents"])
    return view


# Support agent tools -----------------------------------------------------------

def find_customer_orders(ctx: AgentContext, args: dict[str, Any]) -> ToolCall:
    kind = args.get("order_type")
    display = f'find_customer_orders(type="{kind}")' if kind else "find_customer_orders()"
    try:
        items = ctx.datasets[ORDERS].query("by-customer", ctx.customer_id or "")
    except AccessDenied:
        return _denied_call("find_customer_orders", display, ORDERS, ctx)
    if kind:
        items = [i for i in items if i.get("type") == kind]
    rows = [{"id": i["id"], "type": i["type"], "status": i.get("status"), "created_at": i["created_at"],
             **({"amount": fmt.bilingual_money(i["amount_cents"])} if "amount_cents" in i else {})} for i in items]
    return ToolCall("find_customer_orders", display, "ok", _items(len(rows)),
                    sources=[f"{ORDERS} / {r['id']}" for r in rows] or [ORDERS],
                    audit={"en": f"find_customer_orders → {ORDERS}", "fr": f"find_customer_orders → {ORDERS}"},
                    model_result={"status": "ok", "dataset": ORDERS, "active_orders": rows})


def lookup_order(ctx: AgentContext, args: dict[str, Any]) -> ToolCall:
    order_id = str(args.get("order_id", "")).strip().upper()
    display = f'lookup_order("{order_id}")'
    try:
        item = ctx.datasets[ORDERS].get(order_id)
    except AccessDenied:
        return _denied_call("lookup_order", display, ORDERS, ctx)
    if not item:
        return ToolCall("lookup_order", display, "not_found",
                        {"en": "No active order with this number", "fr": "Aucune commande active avec ce numéro"},
                        model_result={"status": "not_found", "dataset": ORDERS,
                                      "message": "No active order with this number. Completed orders and closed "
                                                 "accounts are kept in customer-archive."})
    if item.get("customer_id") != ctx.customer_id:
        return ToolCall("lookup_order", display, "refused",
                        {"en": "Belongs to another customer; not returned",
                         "fr": "Appartient à un autre client; non retourné"},
                        model_result={"status": "refused",
                                      "message": "This order belongs to a different customer than the open case."})
    ctx.orders_read[order_id] = item
    return ToolCall("lookup_order", display, "ok", _items(1), sources=[f"{ORDERS} / {order_id}"],
                    audit={"en": f"lookup_order → {ORDERS} / {order_id}", "fr": f"lookup_order → {ORDERS} / {order_id}"},
                    model_result={"status": "ok", "dataset": ORDERS, "order": _order_view(item, ctx.business_date)})


def lookup_archive(ctx: AgentContext, args: dict[str, Any]) -> ToolCall:
    display = "lookup_archive()"
    try:
        items = ctx.datasets[ARCHIVE].query("by-customer", ctx.customer_id or "")
    except AccessDenied:
        return _denied_call("lookup_archive", display, ARCHIVE, ctx)
    rows = []
    for i in items:
        row = {k: i[k] for k in ("id", "record", "type", "account_type", "status", "closed_on", "account_masked",
                                 "final_statement", "created_at", "completed_at") if k in i}
        rows.append(row)
    return ToolCall("lookup_archive", display, "ok", _items(len(rows)),
                    sources=[f"{ARCHIVE} / {r['id']}" for r in rows] or [ARCHIVE],
                    audit={"en": f"lookup_archive → {ARCHIVE}", "fr": f"lookup_archive → {ARCHIVE}"},
                    model_result={"status": "ok", "dataset": ARCHIVE, "records": rows})


# Reporting agent tools ---------------------------------------------------------

def _month_bounds(month: str) -> tuple[date, date]:
    first = date.fromisoformat(month + "-01")
    nxt = date(first.year + (first.month == 12), first.month % 12 + 1, 1)
    return first, nxt - timedelta(days=1)


def _both(ctx: AgentContext, index: str, value: str, start: str | None = None,
          end: str | None = None) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for name in (ORDERS, ARCHIVE):
        try:
            out[name] = ctx.datasets[name].query(index, value, start, end)
        except AccessDenied:
            ctx.denied.add(name)
    return out


def _local_day(value: str) -> date:
    return fmt.local(value).date()


def _is_late(item: dict[str, Any], as_of: date) -> bool:
    ordered = date.fromisoformat(item["ordered_on"])
    end = date.fromisoformat(item["delivered_on"]) if item.get("delivered_on") else as_of
    return fmt.business_days_between(ordered, end) > LATE_THRESHOLD_BUSINESS_DAYS


def _branch(transit: str) -> dict[str, Any]:
    return {"transit": transit, "name": BRANCHES.get(transit, (transit,))[0]}


def summarize_orders(ctx: AgentContext, args: dict[str, Any]) -> ToolCall:
    kind = args.get("order_type", "replacement_card")
    month = str(args.get("month", f"{ctx.business_date:%Y-%m}"))
    display = f'summarize_orders(type="{kind}", month="{month}")'
    if kind not in ORDER_TYPES:
        return ToolCall("summarize_orders", display, "error", {"en": "Unknown order type", "fr": "Type inconnu"},
                        model_result={"status": "error", "message": f"order_type must be one of {ORDER_TYPES}"})
    try:
        _month_bounds(month)
    except ValueError:
        return ToolCall("summarize_orders", display, "error", {"en": "Invalid month", "fr": "Mois invalide"},
                        model_result={"status": "error", "message": "month must look like 2026-11"})
    found = _both(ctx, "by-type-month", f"{kind}#{month}")
    if not found:
        return _denied_call("summarize_orders", display, ORDERS, ctx)
    items = [i for rows in found.values() for i in rows]
    result: dict[str, Any] = {"status": "ok", "order_type": kind, "month": month, "total_orders": len(items),
                              "by_status": dict(Counter(i.get("status") for i in items)),
                              "datasets_read": sorted(found), "datasets_denied": sorted(ctx.denied)}
    if kind == "replacement_card":
        late = [i for i in items if _is_late(i, ctx.business_date)]
        by_branch = Counter(i["branch_transit"] for i in late)
        ranking = [{**_branch(t), "late_orders": n} for t, n in sorted(by_branch.items(), key=lambda kv: (-kv[1], kv[0]))]
        result.update({"late_threshold_business_days": LATE_THRESHOLD_BUSINESS_DAYS, "late_orders": len(late),
                       "late_share_percent": round(100 * len(late) / len(items), 1) if items else 0,
                       "late_still_open": sum(1 for i in late if not i.get("delivered_on")),
                       "late_by_branch": ranking})
        ctx.visuals["bars"] = [[r["name"], r["transit"], r["late_orders"]] for r in ranking]
        ctx.visuals["totals"] = {"late": len(late), "total": len(items)}
    elif kind == "etransfer":
        result["total_amount"] = fmt.bilingual_money(sum(i.get("amount_cents", 0) for i in items))
    note = {"en": "aggregates only, no customer rows returned", "fr": "agrégats seulement, aucune ligne client retournée"}
    if ctx.denied:
        note = {"en": "partial: " + ", ".join(sorted(ctx.denied)) + " denied",
                "fr": "partiel : accès refusé à " + ", ".join(sorted(ctx.denied))}
    return ToolCall("summarize_orders", display, "ok" if not ctx.denied else "denied", note, sources=sorted(found),
                    audit={"en": "summarize_orders → " + ", ".join(sorted(found)),
                           "fr": "summarize_orders → " + ", ".join(sorted(found))},
                    model_result=result)


def _flags(ctx: AgentContext, day: date) -> list[dict[str, Any]]:
    flags: list[dict[str, Any]] = []
    start = fmt.utc_start(day - timedelta(days=2))
    end = fmt.utc_end(day)
    # Rule 1: five or more transfers at or above 95% of the per-transfer limit within 48 hours.
    transfers: list[dict[str, Any]] = []
    for month in sorted({f"{(day - timedelta(days=2)):%Y-%m}", f"{day:%Y-%m}"}):
        for rows in _both(ctx, "by-type-month", f"etransfer#{month}", start, end).values():
            transfers.extend(rows)
    near = defaultdict(list)
    for t in transfers:
        if t.get("amount_cents", 0) >= NEAR_LIMIT_SHARE * t.get("transfer_limit_cents", 300_000):
            near[t["customer_ref"]].append(fmt.parse_utc(t["sent_at"]))
    for ref, times in sorted(near.items()):
        times.sort()
        best = max((sum(1 for u in times if timedelta(0) <= u - s <= timedelta(hours=48)) for s in times), default=0)
        if best >= 5:
            flags.append({"ref": ref, "rule": "transfers_near_limit", "count": best,
                          "text": {"en": f"{best} e-Transfers just under the transfer limit within 48 hours",
                                   "fr": f"{best} virements juste sous la limite par virement en 48 heures"}})
    # Rule 2: three or more replacement cards in 30 days to three or more addresses.
    window_start = day - timedelta(days=29)
    cards: list[dict[str, Any]] = []
    for month in sorted({f"{window_start:%Y-%m}", f"{day:%Y-%m}"}):
        for rows in _both(ctx, "by-type-month", f"replacement_card#{month}", fmt.utc_start(window_start), end).values():
            cards.extend(rows)
    per_customer = defaultdict(list)
    for c in cards:
        per_customer[c["customer_ref"]].append(c)
    for ref, rows in sorted(per_customer.items()):
        addresses = {r.get("delivery_address_id") for r in rows}
        if len(rows) >= 3 and len(addresses) >= 3:
            flags.append({"ref": ref, "rule": "card_reorders_new_addresses", "count": len(rows),
                          "text": {"en": f"Replacement card ordered {len(rows)} times in 30 days, to {len(addresses)} addresses",
                                   "fr": f"Carte de remplacement commandée {len(rows)} fois en 30 jours, à {len(addresses)} adresses"}})
    # Rule 3: a closed account in the archive shares contact details with a new open order.
    try:
        closed = ctx.datasets[ARCHIVE].query("closed-accounts", "CLOSED")
        open_orders = ctx.datasets[ORDERS].query("open-orders", "OPEN")
    except AccessDenied as exc:
        ctx.denied.add(exc.dataset)
        return flags
    closed_by_contact = {c["contact_hash"]: c for c in closed}
    for o in open_orders:
        match = closed_by_contact.get(o.get("contact_hash"))
        if match and match["customer_id"] != o["customer_id"]:
            flags.append({"ref": o["customer_ref"], "rule": "closed_account_contact_reuse", "count": 1,
                          "text": {"en": "Closed account in the archive and a new order with the same contact details",
                                   "fr": "Compte fermé dans les archives et nouvelle commande avec les mêmes coordonnées"}})
    return flags


def daily_summary(ctx: AgentContext, args: dict[str, Any]) -> ToolCall:
    raw = str(args.get("day", ctx.business_date.isoformat()))
    display = f'summarize_orders(day="{raw}", flags=true)'
    try:
        day = date.fromisoformat(raw)
    except ValueError:
        return ToolCall("summarize_orders", display, "error", {"en": "Invalid day", "fr": "Jour invalide"},
                        model_result={"status": "error", "message": "day must look like 2026-12-01"})
    if day != ctx.business_date:
        return ToolCall("summarize_orders", display, "error",
                        {"en": "Only the current business date is available", "fr": "Seule la date ouvrable courante est disponible"},
                        model_result={"status": "error", "message": f"Daily summaries are computed for the current "
                                                                    f"business date only: {ctx.business_date}."})
    try:
        open_orders = ctx.datasets[ORDERS].query("open-orders", "OPEN")
    except AccessDenied:
        return _denied_call("summarize_orders", display, ORDERS, ctx)
    pending_old = [o for o in open_orders if o["type"] == "etransfer" and o.get("status") == "pending_deposit"
                   and (day - _local_day(o["sent_at"])).days > PENDING_TRANSFER_DAYS]
    cards_late = [o for o in open_orders if o["type"] == "replacement_card" and _is_late(o, day)]
    flags = _flags(ctx, day)
    # Volumes: orders created on the day versus the 30 days before it.
    volumes = {}
    for kind in ("etransfer", "replacement_card"):
        rows = []
        prior_start = day - timedelta(days=30)
        for month in sorted({f"{prior_start:%Y-%m}", f"{day:%Y-%m}"}):
            for found in _both(ctx, "by-type-month", f"{kind}#{month}", fmt.utc_start(prior_start), fmt.utc_end(day)).values():
                rows.extend(found)
        today = sum(1 for r in rows if _local_day(r["created_at"]) == day)
        prior = [r for r in rows if _local_day(r["created_at"]) < day]
        volumes[kind] = {"on_day": today, "daily_average_prior_30_days": round(len(prior) / 30, 1)}
    result = {"status": "ok", "day": day.isoformat(), "open_service_orders": len(open_orders),
              "open_by_type": dict(Counter(o["type"] for o in open_orders)),
              "etransfers_pending_over_7_days": len(pending_old),
              "card_orders_past_7_business_days": len(cards_late), "flagged_for_review": len(flags),
              "flags": [{"ref": f["ref"], "rule": f["rule"], "description": f["text"]["en"]} for f in flags],
              "volumes": volumes, "datasets_denied": sorted(ctx.denied)}
    ctx.visuals["tiles"] = [
        [len(open_orders), {"en": "Open service orders", "fr": "Commandes de service ouvertes"}],
        [len(pending_old), {"en": "e-Transfers pending over 7 days", "fr": "Virements en attente depuis plus de 7 jours"}],
        [len(cards_late), {"en": "Card orders past 7 business days", "fr": "Commandes de cartes au-delà de 7 jours ouvrables"}],
        [len(flags), {"en": "Flagged for review", "fr": "Signalés pour examen"}],
    ]
    ctx.visuals["flags"] = [[f["ref"], f["text"], f["rule"]] for f in flags]
    read = [ORDERS] + ([ARCHIVE] if ARCHIVE not in ctx.denied else [])
    n = len(flags)
    note = {"en": f"aggregates and {n} masked reference{'s' if n != 1 else ''}",
            "fr": f"agrégats et {n} référence{'s' if n != 1 else ''} masquée{'s' if n != 1 else ''}"}
    return ToolCall("summarize_orders", display, "ok" if not ctx.denied else "denied", note, sources=read,
                    audit={"en": "summarize_orders → " + ", ".join(read), "fr": "summarize_orders → " + ", ".join(read)},
                    model_result=result)


SUPPORT_TOOLS = [
    Tool("find_customer_orders",
         "List the active service orders for the customer on the open case. Use this when the staff member does "
         "not give an order number.",
         {"type": "object", "properties": {"order_type": {"type": "string", "enum": ORDER_TYPES}}},
         find_customer_orders),
    Tool("lookup_order", "Read one active service order by its number, such as ET-20931 or RC-55102.",
         {"type": "object", "properties": {"order_id": {"type": "string"}}, "required": ["order_id"]}, lookup_order),
    Tool("lookup_archive",
         "Read closed accounts and completed orders for the customer on the open case from customer-archive.",
         {"type": "object", "properties": {}}, lookup_archive),
]

def summarize(ctx: AgentContext, args: dict[str, Any]) -> ToolCall:
    if args.get("day"):
        return daily_summary(ctx, args)
    return summarize_orders(ctx, args)


REPORTING_TOOLS = [
    Tool("summarize_orders",
         "Aggregates across customer-orders and customer-archive; returns aggregates and masked client references "
         "only. Two modes. Monthly: pass order_type and month (YYYY-MM); for replacement_card it also counts orders "
         "that took more than 7 business days, by branch. Daily: pass day (YYYY-MM-DD, current business date only) "
         "and flags=true for open orders, stale e-Transfers, late card orders, volumes versus the 30-day average, and "
         "patterns flagged by fixed compliance rules.",
         {"type": "object", "properties": {"order_type": {"type": "string", "enum": ORDER_TYPES},
                                           "month": {"type": "string"}, "day": {"type": "string"},
                                           "flags": {"type": "boolean"}}}, summarize),
]

TOOLSETS = {"support": SUPPORT_TOOLS, "reporting": REPORTING_TOOLS}
TOOL_NAMES = {"support": ["lookup_order", "find_customer_orders", "lookup_archive"],
              "reporting": ["summarize_orders"]}
