"""Deterministic synthetic dataset for NorthWind Bank.

Everything here is fictional. The generator is seeded so every run produces
the same records, and it is shaped so the reporting tools compute the
figures shown in the original design mockup from the data itself.
"""
from __future__ import annotations

import hashlib
import random
from datetime import date, datetime, time, timedelta, timezone
from typing import Any

from .formatting import add_business_days, business_days_between
from .settings import TORONTO

AS_OF = date(2026, 12, 1)
SNAPSHOT_HOUR = 18
TRANSFER_LIMIT_CENTS = 300_000

BRANCHES = {
    "00218": ("Toronto, King St W", "Toronto", "ON"),
    "00412": ("Montréal, rue Sainte-Catherine", "Montréal", "QC"),
    "00731": ("Calgary, Stephen Ave", "Calgary", "AB"),
    "00105": ("Halifax, Barrington St", "Halifax", "NS"),
    "00904": ("Vancouver, Granville St", "Vancouver", "BC"),
    "00350": ("Ottawa, Sparks St", "Ottawa", "ON"),
    "00566": ("Winnipeg, Portage Ave", "Winnipeg", "MB"),
}
LATE_OPEN = {"00218": 4, "00412": 2, "00731": 2, "00105": 1, "00904": 1}       # plus RC-55102 in 00412
LATE_DELIVERED = {"00218": 8, "00412": 6, "00731": 5, "00105": 5, "00904": 3}
ONTIME_OPEN_CARDS = 180
NOV_CARD_TOTAL = 1412
DEC1_CARDS = 9
OLD_PENDING_TRANSFERS = 46
RECENT_PENDING_TRANSFERS = 251
TRANSFERS_PER_DAY = 115
OPEN_CHEQUE_BOOKS = 289          # plus the 9M4D order
OPEN_DOCUMENT_REQUESTS = 493
CLOSED_CHEQUE_BOOKS = 300
CLOSED_DOCUMENT_REQUESTS = 400
CLOSED_ACCOUNTS = 260

ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"

CUSTOMERS: dict[str, dict[str, Any]] = {
    "avery": {"customer_id": "NW40871Q4471", "name": "Avery Sample", "initials": "AS", "since": 2014,
              "language": "en", "transit": "00412", "account": {"type": "chequing", "masked": "•••• 4471"}},
    "jordan": {"customer_id": "NW52290X8820", "name": "Jordan Exemple", "initials": "JE", "since": 2019,
               "language": "fr", "transit": "00412", "account": {"type": "chequing", "masked": "•••• 8820"}},
    "casey": {"customer_id": "NW11736C2019", "name": "Casey Demo", "initials": "CD", "since": 2011,
              "language": "en", "transit": "00218", "account": {"type": "savings_closed", "masked": "•••• 6031",
                                                                "closed_year": 2019}},
}


def utc(d: date, hh: int, mm: int = 0) -> str:
    local = datetime.combine(d, time(hh, mm), tzinfo=TORONTO)
    return local.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Generator:
    def __init__(self, seed: int = 20261201):
        self.rng = random.Random(seed)
        self.used_ids: set[str] = set()
        self.orders: list[dict[str, Any]] = []
        self.archive: list[dict[str, Any]] = []

    # identifiers -----------------------------------------------------------
    def customer_id(self) -> str:
        while True:
            cid = "NW" + "".join(self.rng.choice(ALPHABET) for _ in range(10))
            if cid not in self.used_ids and cid[-4:] not in {"7H2K", "3QF9", "9M4D"}:
                self.used_ids.add(cid)
                return cid

    def order_id(self, prefix: str) -> str:
        while True:
            oid = f"{prefix}-{self.rng.randint(10000, 99999)}"
            if oid not in self.used_ids and oid not in {"ET-20931", "RC-55102"}:
                self.used_ids.add(oid)
                return oid

    def contact(self) -> str:
        return hashlib.sha256(f"contact-{self.rng.random()}".encode()).hexdigest()[:20]

    def address(self) -> str:
        return hashlib.sha256(f"addr-{self.rng.random()}".encode()).hexdigest()[:16]

    def branch(self) -> str:
        return self.rng.choice(list(BRANCHES))

    def when(self, d: date, start_hour: int = 8, end_hour: int = 17) -> str:
        return utc(d, self.rng.randint(start_hour, end_hour), self.rng.randint(0, 59))

    # records ---------------------------------------------------------------
    def base(self, oid: str, kind: str, created_at: str, customer_id: str, transit: str, contact: str) -> dict[str, Any]:
        created_local = datetime.fromisoformat(created_at.replace("Z", "+00:00")).astimezone(TORONTO)
        return {
            "id": oid, "record": "order", "type": kind, "customer_id": customer_id,
            "customer_ref": "Client ••• " + customer_id[-4:], "created_at": created_at,
            "type_month": f"{kind}#{created_local:%Y-%m}", "branch_transit": transit,
            "contact_hash": contact,
        }

    def place(self, item: dict[str, Any], open_: bool) -> dict[str, Any]:
        if open_:
            item["open_flag"] = "OPEN"
            self.orders.append(item)
        else:
            self.archive.append(item)
        return item

    def card(self, ordered: date, *, delivered: date | None, transit: str | None = None, oid: str | None = None,
             customer_id: str | None = None, contact: str | None = None, address: str | None = None,
             method: str = "regular_mail", hour: int | None = None) -> dict[str, Any]:
        transit = transit or self.branch()
        created = utc(ordered, hour, 5) if hour is not None else self.when(ordered)
        item = self.base(oid or self.order_id("RC"), "replacement_card", created, customer_id or self.customer_id(),
                         transit, contact or self.contact())
        mailed = add_business_days(ordered, 1)
        _, city, prov = BRANCHES[transit]
        item.update({
            "ordered_on": ordered.isoformat(), "delivery_method": method, "activated": delivered is not None,
            "deliver_city": city, "deliver_province": prov, "delivery_address_id": address or self.address(),
            "card_masked": "•••• " + "".join(self.rng.choice("0123456789") for _ in range(4)),
        })
        if mailed <= AS_OF:
            item["mailed_on"] = mailed.isoformat()
        if delivered:
            item.update({"status": "delivered", "delivered_on": delivered.isoformat(),
                         "completed_at": utc(delivered, 14)})
        else:
            item["status"] = "in_transit" if "mailed_on" in item else "processing"
        return self.place(item, open_=delivered is None)

    def transfer(self, sent_at: str, *, pending: bool, amount: int | None = None, customer_id: str | None = None,
                 transit: str | None = None, oid: str | None = None, account: str | None = None) -> dict[str, Any]:
        item = self.base(oid or self.order_id("ET"), "etransfer", sent_at, customer_id or self.customer_id(),
                         transit or self.branch(), self.contact())
        if amount is None:
            amount = int(min(self.rng.lognormvariate(10.3, 0.9), TRANSFER_LIMIT_CENTS * 0.85)) // 100 * 100
            amount = max(amount, 2_000)
        sent_day = datetime.fromisoformat(sent_at.replace("Z", "+00:00")).astimezone(TORONTO).date()
        item.update({
            "amount_cents": amount, "currency": "CAD", "sent_at": sent_at,
            "expires_on": (sent_day + timedelta(days=30)).isoformat(),
            "from_account_type": "chequing", "from_account_masked": account or "•••• " + "".join(
                self.rng.choice("0123456789") for _ in range(4)),
            "recipient_masked": self.rng.choice("ABCDEFGHJKLMNPRSTW") + "•••@" + self.rng.choice(
                ["example.ca", "example.com", "example.org"]),
            "transfer_limit_cents": TRANSFER_LIMIT_CENTS,
        })
        if pending:
            item["status"] = "pending_deposit"
        else:
            dep = datetime.fromisoformat(sent_at.replace("Z", "+00:00")) + timedelta(minutes=self.rng.randint(5, 900))
            dep = min(dep, datetime.combine(AS_OF, time(SNAPSHOT_HOUR - 1), tzinfo=TORONTO).astimezone(timezone.utc))
            item.update({"status": "deposited", "completed_at": dep.strftime("%Y-%m-%dT%H:%M:%SZ")})
        return self.place(item, open_=pending)

    def simple(self, kind: str, created: date, *, open_: bool, customer_id: str | None = None,
               contact: str | None = None, hour: int | None = None) -> dict[str, Any]:
        prefix = {"cheque_book": "CB", "document_request": "DR"}[kind]
        created_at = utc(created, hour, 20) if hour is not None else self.when(created)
        item = self.base(self.order_id(prefix), kind, created_at, customer_id or self.customer_id(),
                         self.branch(), contact or self.contact())
        item["ordered_on"] = created.isoformat()
        if kind == "document_request":
            item["document"] = self.rng.choice(["bank_letter", "statement_copy", "void_cheque", "tax_slip_copy"])
        if open_:
            item["status"] = "processing"
        else:
            item.update({"status": "completed", "completed_at": utc(min(created + timedelta(days=4), AS_OF), 12)})
        return self.place(item, open_=open_)

    def closed_account(self, customer_id: str, closed_on: date, contact: str, *, rid: str | None = None,
                       kind: str = "savings", transit: str | None = None) -> dict[str, Any]:
        item = {
            "id": rid or self.order_id("AC"), "record": "closed_account", "account_type": kind,
            "customer_id": customer_id, "customer_ref": "Client ••• " + customer_id[-4:],
            "closed_on": closed_on.isoformat(), "created_at": utc(closed_on, 12), "closed_flag": "CLOSED",
            "branch_transit": transit or self.branch(), "contact_hash": contact,
            "account_masked": "•••• " + "".join(self.rng.choice("0123456789") for _ in range(4)),
            "final_statement": f"STMT-{closed_on:%Y%m}-{self.rng.randint(1000, 9999)}",
        }
        self.archive.append(item)
        return item

    # scenario ---------------------------------------------------------------
    def days(self, start: date, end: date) -> list[date]:
        out, d = [], start
        while d <= end:
            out.append(d)
            d += timedelta(days=1)
        return out

    def build(self) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        nov = self.days(date(2026, 11, 1), date(2026, 11, 30))
        nov_weekdays = [d for d in nov if d.weekday() < 5]

        # Replacement cards -------------------------------------------------
        nov_cards = 0
        jordan = CUSTOMERS["jordan"]
        self.card(date(2026, 11, 17), delivered=None, transit="00412", oid="RC-55102",
                  customer_id=jordan["customer_id"], hour=10)
        nov_cards += 1
        for transit, n in LATE_OPEN.items():
            for _ in range(n):
                self.card(self.rng.choice([d for d in nov_weekdays if d <= date(2026, 11, 19)]), delivered=None,
                          transit=transit)
                nov_cards += 1
        for transit, n in LATE_DELIVERED.items():
            for _ in range(n):
                ordered = self.rng.choice([d for d in nov_weekdays if d <= date(2026, 11, 13)])
                self.card(ordered, delivered=add_business_days(ordered, self.rng.randint(8, 11)), transit=transit)
                nov_cards += 1
        # 3QF9: three cards in 30 days to three addresses, none of them late.
        q = "NWK8D4RT3QF9"
        q_contact = self.contact()
        self.card(date(2026, 11, 6), delivered=date(2026, 11, 12), customer_id=q, contact=q_contact, transit="00350")
        self.card(date(2026, 11, 17), delivered=date(2026, 11, 23), customer_id=q, contact=q_contact,
                  transit="00350")
        self.card(date(2026, 11, 27), delivered=None, customer_id=q, contact=q_contact, transit="00350")
        nov_cards += 3
        for _ in range(ONTIME_OPEN_CARDS):
            self.card(self.rng.choice([d for d in nov if d >= date(2026, 11, 20)]), delivered=None)
            nov_cards += 1
        while nov_cards < NOV_CARD_TOTAL:
            ordered = self.rng.choice([d for d in nov if d <= date(2026, 11, 25)])
            delivered = add_business_days(ordered, self.rng.randint(3, 7))
            if delivered > date(2026, 11, 30):
                continue
            self.card(ordered, delivered=delivered)
            nov_cards += 1
        for _ in range(DEC1_CARDS):
            self.card(AS_OF, delivered=None)

        # e-Transfers ---------------------------------------------------------
        avery = CUSTOMERS["avery"]
        self.transfer(utc(date(2026, 11, 28), 9, 14), pending=True, amount=125_000, oid="ET-20931",
                      customer_id=avery["customer_id"], transit="00412", account="•••• 4471")
        self.transfer(utc(date(2026, 11, 12), 19, 2), pending=False, amount=8_000,
                      customer_id=avery["customer_id"], transit="00412", account="•••• 4471")
        structuring = [((date(2026, 11, 29), 11, 2), 298_000, False), ((date(2026, 11, 29), 15, 40), 295_000, False),
                       ((date(2026, 11, 30), 9, 12), 299_500, False), ((date(2026, 11, 30), 13, 55), 294_000, False),
                       ((date(2026, 11, 30), 16, 21), 297_500, True), ((date(2026, 12, 1), 8, 47), 299_000, True)]
        s_id = "NWP2M6W87H2K"
        for (d, hh, mm), amount, pending in structuring:
            self.transfer(utc(d, hh, mm), pending=pending, amount=amount, customer_id=s_id, transit="00218",
                          account="•••• 5150")
        slots: list[str] = []
        for d in self.days(date(2026, 11, 1), AS_OF):
            for _ in range(TRANSFERS_PER_DAY + self.rng.randint(-12, 12)):
                slots.append(self.when(d, 7, SNAPSHOT_HOUR - 1))
        old = [s for s in slots if s < utc(date(2026, 11, 24), 0)]
        recent = [s for s in slots if s >= utc(date(2026, 11, 24), 0)]
        old_pending = set(self.rng.sample(range(len(old)), OLD_PENDING_TRANSFERS))
        # Recent transfers are more likely to still be waiting for deposit.
        weights = [1 + 6 * (s >= utc(date(2026, 11, 30), 0)) + 10 * (s >= utc(AS_OF, 0)) for s in recent]
        recent_pending: set[int] = set()
        while len(recent_pending) < RECENT_PENDING_TRANSFERS:
            recent_pending.add(self.rng.choices(range(len(recent)), weights=weights)[0])
        for i, s in enumerate(old):
            self.transfer(s, pending=i in old_pending)
        for i, s in enumerate(recent):
            self.transfer(s, pending=i in recent_pending)

        # Cheque books and document requests ---------------------------------
        recent_days = self.days(date(2026, 11, 20), AS_OF)
        for _ in range(OPEN_CHEQUE_BOOKS):
            self.simple("cheque_book", self.rng.choice(recent_days), open_=True)
        for _ in range(OPEN_DOCUMENT_REQUESTS):
            self.simple("document_request", self.rng.choice(recent_days), open_=True)
        for _ in range(CLOSED_CHEQUE_BOOKS):
            self.simple("cheque_book", self.rng.choice(nov[:20]), open_=False)
        for _ in range(CLOSED_DOCUMENT_REQUESTS):
            self.simple("document_request", self.rng.choice(nov[:24]), open_=False)

        # Closed accounts ------------------------------------------------------
        casey = CUSTOMERS["casey"]
        self.closed_account(casey["customer_id"], date(2019, 6, 14), self.contact(), rid="AC-61903",
                            transit="00218")
        m_contact = self.contact()
        self.closed_account("NWB5T9HC2R7F", date(2024, 3, 8), m_contact, transit="00731")
        self.simple("cheque_book", date(2026, 11, 30), open_=True, customer_id="NWZ3V7QL9M4D", contact=m_contact,
                    hour=15)
        for _ in range(CLOSED_ACCOUNTS):
            year = self.rng.randint(2015, 2026)
            closed = date(year, self.rng.randint(1, 12), self.rng.randint(1, 28))
            if closed > AS_OF:
                closed = date(2025, closed.month, closed.day)
            self.closed_account(self.customer_id(), closed, self.contact(),
                                kind=self.rng.choice(["savings", "chequing", "tfsa"]))
        return self.orders, self.archive


def build_dataset(seed: int = 20261201) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    return Generator(seed).build()


def seed_cases() -> list[dict[str, Any]]:
    """Starting work items for the two agents, matching the design mockup."""
    c = CUSTOMERS
    return [
        {"id": "etransfer", "agent": "support", "customer": c["avery"], "order_hint": None,
         "title": {"en": "Interac e-Transfer still pending", "fr": "Virement Interac toujours en attente"},
         "question": {"en": "Customer says the $1,250.00 CAD e-Transfer she sent on November 28 still has not gone "
                            "through. What is the status?",
                      "fr": "La cliente dit que le virement de 1 250,00 $ CA envoyé le 28 novembre n'est toujours "
                            "pas passé. Quel est l'état?"}},
        {"id": "card", "agent": "support", "customer": c["jordan"],
         "title": {"en": "Replacement debit card not received", "fr": "Carte de débit de remplacement non reçue"},
         "question": {"en": "Customer ordered a replacement debit card on November 17 and it has not arrived. "
                            "Where is it?",
                      "fr": "Le client a commandé une carte de débit de remplacement le 17 novembre et elle n'est "
                            "pas arrivée. Où est-elle?"}},
        {"id": "closed", "agent": "support", "customer": c["casey"],
         "title": {"en": "Statement for an account closed in 2019", "fr": "Relevé d'un compte fermé en 2019"},
         "question": {"en": "Customer needs the final statement for a savings account he closed in 2019. Can you "
                            "pull it?",
                      "fr": "Le client a besoin du relevé final d'un compte d'épargne fermé en 2019. Peux-tu le "
                            "récupérer?"}},
        {"id": "late", "agent": "reporting",
         "title": {"en": "Late replacement-card orders, November",
                   "fr": "Commandes de cartes de remplacement en retard, novembre"},
         "scope": {"en": "Aggregates only · November 1 to 30, 2026",
                   "fr": "Agrégats seulement · du 1er au 30 novembre 2026"},
         "sub": {"en": "By branch", "fr": "Par succursale"}, "cadence": "monthly",
         "question": {"en": "How many replacement-card orders took more than 7 business days in November, and "
                            "which branches had the most?",
                      "fr": "Combien de commandes de cartes de remplacement ont pris plus de 7 jours ouvrables en "
                            "novembre, et quelles succursales en comptent le plus?"}},
        {"id": "daily", "agent": "reporting",
         "title": {"en": "Daily summary, December 1", "fr": "Sommaire quotidien, 1er décembre"},
         "scope": {"en": "Aggregates and flagged patterns · December 1, 2026",
                   "fr": "Agrégats et tendances signalées · 1er décembre 2026"},
         "sub": {"en": "Operations and compliance", "fr": "Opérations et conformité"}, "cadence": "daily",
         "question": {"en": "Give me the summary for December 1 and anything that needs a compliance review.",
                      "fr": "Donne-moi le sommaire du 1er décembre et tout ce qui nécessite un examen de "
                            "conformité."}},
    ]


# Public demo account. Its password is published on the sign-in page on purpose;
# the account is only accepted while NW_DEMO_ENABLED is on, and its agent runs
# are capped per visitor and per day.
DEMO_PASSWORD = "northwind-demo"
DEMO_ACCOUNT: dict[str, Any] = {"username": "demo", "display_name": "Demo visitor", "initials": "DV", "staff_id": "demo",
                "agents": ["support", "reporting"], "demo": True,
                "title": {"en": "Public demo account", "fr": "Compte de démonstration public"}}

STAFF: list[dict[str, Any]] = [
    {"username": "atremblay", "display_name": "A. Tremblay", "initials": "AT", "staff_id": "20418",
     "agents": ["support"], "title": {"en": "Contact Centre", "fr": "Centre de contact"}},
    {"username": "mokafor", "display_name": "M. Okafor", "initials": "MO", "staff_id": "31207",
     "agents": ["reporting"], "title": {"en": "Operations Analytics", "fr": "Analytique des opérations"}},
    {"username": "rsingh", "display_name": "R. Singh", "initials": "RS", "staff_id": "18833",
     "agents": ["support", "reporting"], "title": {"en": "Contact Centre Supervisor",
                                                   "fr": "Superviseure, Centre de contact"}},
]


def late_card(item: dict[str, Any]) -> bool:
    ordered = date.fromisoformat(item["ordered_on"])
    end = date.fromisoformat(item["delivered_on"]) if item.get("delivered_on") else AS_OF
    return business_days_between(ordered, end) > 7
