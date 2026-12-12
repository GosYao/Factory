"""Actions an agent may propose. Agents never perform them.

The agent picks a code; the title, team, and eligibility come from here and
from the order record, so a proposal cannot name a team, amount, or order
the agent did not actually read.
"""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from . import formatting as fmt

ACCOUNT_TYPES = {"chequing": {"en": "chequing", "fr": "chèques"}, "savings": {"en": "savings", "fr": "épargne"}}

TEAMS = {
    "payments-ops": {"en": "Payments Operations", "fr": "Opérations de paiement"},
    "card-services": {"en": "Card Services", "fr": "Services de cartes"},
    "records-services": {"en": "Records Services", "fr": "Services des dossiers"},
}


def _cancel_etransfer(order: dict[str, Any] | None) -> dict[str, Any] | None:
    if not order or order.get("type") != "etransfer" or order.get("status") != "pending_deposit":
        return None
    acct = ACCOUNT_TYPES.get(order.get("from_account_type", "chequing"), ACCOUNT_TYPES["chequing"])
    masked = order.get("from_account_masked", "")
    oid = order["id"]
    return {
        "kind": "approve", "team_code": "payments-ops",
        "title": {"en": f"Cancel e-Transfer {oid} and return {fmt.money(order['amount_cents'], 'en')} to {acct['en']} {masked}",
                  "fr": f"Annuler le virement {oid} et retourner {fmt.money(order['amount_cents'], 'fr')} au compte {acct['fr']} {masked}"},
        "verb": {"en": "move money", "fr": "déplacer de fonds"},
    }


def _reissue_card(order: dict[str, Any] | None) -> dict[str, Any] | None:
    if (not order or order.get("type") != "replacement_card" or order.get("activated")
            or order.get("status") not in {"processing", "in_transit"}):
        return None
    oid = order["id"]
    return {
        "kind": "approve", "team_code": "card-services",
        "title": {"en": f"Cancel card order {oid} and reissue by courier (2 business days)",
                  "fr": f"Annuler la commande de carte {oid} et réémettre par messagerie (2 jours ouvrables)"},
        "verb": {"en": "cancel or issue cards", "fr": "annuler ni émettre de cartes"},
    }


def _handoff_records(_order: dict[str, Any] | None) -> dict[str, Any]:
    return {
        "kind": "handoff", "team_code": "records-services",
        "title": {"en": "Hand this request to Records Services", "fr": "Transférer cette demande aux Services des dossiers"},
        "note": {"en": "Records Services staff have their own access to archived accounts. The agent's access does not change.",
                 "fr": "Le personnel des Services des dossiers a son propre accès aux comptes archivés. L'accès de l'agent ne change pas."},
    }


BUILDERS: dict[str, tuple[Callable[[dict[str, Any] | None], dict[str, Any] | None], bool]] = {
    "cancel_etransfer": (_cancel_etransfer, True), "reissue_card_courier": (_reissue_card, True),
    "handoff_records": (_handoff_records, False)}
ACTION_CODES = ["none", *BUILDERS]


def build_action(code: str, order: dict[str, Any] | None) -> dict[str, Any] | None:
    """Return the action card for ``code`` or None when it does not apply."""
    if code not in BUILDERS:
        return None
    builder, needs_order = BUILDERS[code]
    if needs_order and not order:
        return None
    action = builder(order)
    if not action:
        return None
    action["code"] = code
    action["order_id"] = order["id"] if order else None
    action["team"] = TEAMS[action["team_code"]]
    return action
