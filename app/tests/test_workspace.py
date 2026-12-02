"""Workspace API: sign-in, CSRF, authorization, and the approval flow."""
import unittest
from unittest import mock

from fastapi.testclient import TestClient

from northwind.settings import Settings
from northwind.synthetic import DEMO_PASSWORD, STAFF, seed_cases
from northwind.workspace import auth
from northwind.workspace.seeding import ensure_demo_account, reset_cases
from northwind.workspace.server import MAX_TURNS, create_app
from northwind.workspace.store import MemoryTable, Store

H = {"X-NW-CSRF": "1"}
PASSWORDS = {s["username"]: f"pw-{s['username']}-123" for s in STAFF}


class FakeAgents:
    def __init__(self):
        self.calls = []

    def respond(self, agent, payload):
        self.calls.append((agent, payload))
        cid = payload["case"]["id"]
        if agent == "reporting":
            return {"agent": "reporting", "answer": {"en": "ok", "fr": "ok"}, "sources": [], "tool_calls": [],
                    "audit": [], "denied": None,
                    "visuals": {"bars": [["Toronto", "00218", 12]], "totals": {"late": 38, "total": 1412},
                                "flags": [["Client ••• 7H2K", {"en": "x", "fr": "x"}, "transfers_near_limit"]]}}
        if cid == "closed":
            action = {"kind": "handoff", "code": "handoff_records", "team_code": "records-services",
                      "team": {"en": "Records Services", "fr": "Services des dossiers"},
                      "title": {"en": "Hand off", "fr": "Transférer"}, "note": {"en": "n", "fr": "n"}}
            denied = "customer-archive"
        else:
            action = {"kind": "approve", "code": "cancel_etransfer", "order_id": "ET-20931",
                      "team_code": "payments-ops", "team": {"en": "Payments Operations", "fr": "Opérations de paiement"},
                      "title": {"en": "Cancel", "fr": "Annuler"}, "verb": {"en": "move money", "fr": "déplacer"}}
            denied = None
        return {"agent": "support", "answer": {"en": "ok", "fr": "ok"}, "sources": [], "tool_calls": [],
                "audit": [{"actor": "support-agent", "text": {"en": "lookup", "fr": "lookup"}}], "denied": denied,
                "facts": [], "proposed_action": action, "draft_reply": {"language": "en", "text": "Hi"}}

    def access(self, agent):
        return {"agent": agent, "datasets": []}


def make(**settings):
    store = Store(MemoryTable())
    for s in STAFF:
        store.put_user({**s, "password_hash": auth.hash_password(PASSWORDS[s["username"]])})
    ensure_demo_account(store)
    for i, case in enumerate(seed_cases()):
        meta = {k: v for k, v in case.items() if k != "question"}
        meta.update(created_at="2026-12-01T15:00:00.000000Z", order=i)
        store.put_case(meta)
        store.add_turn(case["id"], 1, "user", "A. Tremblay", text=case["question"])
    agents = FakeAgents()
    app = create_app(Settings(cookie_secure=False, **settings), store, agents)
    return TestClient(app), store, agents


def login(client, user):
    r = client.post("/api/login", json={"username": user, "password": PASSWORDS[user]}, headers=H)
    assert r.status_code == 200, r.text
    return r


class WorkspaceTest(unittest.TestCase):
    def test_public_listener_never_exposes_agent_case_context(self):
        token = "public-listener-regression-token"
        client, store, _ = make(agent_token=token)
        with mock.patch.object(store, "case_meta", wraps=store.case_meta) as lookup:
            for headers in ({"Authorization": f"Bearer {token}"},
                            {}, {"Authorization": "Bearer wrong"},
                            {"Authorization": f"Bearer {token}", "Host": "workspace:8081",
                             "X-Forwarded-Host": "workspace:8081", "X-Forwarded-Port": "8081",
                             "X-Forwarded-For": "127.0.0.1"}):
                with self.subTest(headers=tuple(headers)):
                    response = client.get("/internal/v1/cases/support/card", headers=headers)
                    self.assertNotIn("customer", response.json())
                    self.assertEqual(response.status_code, 404)
            lookup.assert_not_called()

    def test_requires_sign_in(self):
        client, _, _ = make()
        self.assertEqual(client.get("/api/me").status_code, 401)
        self.assertEqual(client.get("/api/cases?agent=support").status_code, 401)

    def test_csrf_header_required(self):
        client, _, _ = make()
        r = client.post("/api/login", json={"username": "atremblay", "password": PASSWORDS["atremblay"]})
        self.assertEqual(r.status_code, 403)

    def test_wrong_password_and_lockout(self):
        client, store, _ = make()
        for _ in range(auth.LOCK_AFTER):
            r = client.post("/api/login", json={"username": "atremblay", "password": "nope"}, headers=H)
            self.assertEqual(r.status_code, 401)
        r = client.post("/api/login", json={"username": "atremblay", "password": PASSWORDS["atremblay"]}, headers=H)
        self.assertEqual(r.status_code, 423)
        self.assertNotIn(auth.COOKIE, r.cookies)

    def test_session_cookie_flags_and_headers(self):
        client, _, _ = make()
        r = login(client, "atremblay")
        cookie = r.headers["set-cookie"].lower()
        self.assertIn("httponly", cookie)
        self.assertIn("samesite=strict", cookie)
        self.assertIn("frame-ancestors 'none'", r.headers["content-security-policy"])
        self.assertEqual(client.get("/api/me").json()["username"], "atremblay")
        client.post("/api/logout", headers=H)
        self.assertEqual(client.get("/api/me").status_code, 401)

    def test_support_staff_cannot_see_reporting(self):
        client, _, _ = make()
        login(client, "atremblay")
        self.assertEqual(client.get("/api/cases?agent=reporting").status_code, 403)
        self.assertEqual(client.get("/api/cases/daily").status_code, 404)
        self.assertEqual(len(client.get("/api/cases?agent=support").json()), 3)

    def test_approval_flow(self):
        client, store, agents = make()
        login(client, "atremblay")
        d = client.get("/api/cases/etransfer").json()
        self.assertTrue(d["needs_agent"])
        d = client.post("/api/cases/etransfer/run", json={"lang": "en"}, headers=H).json()
        self.assertFalse(d["needs_agent"])
        self.assertEqual(d["status"], "needs_approval")
        self.assertEqual(d["action"]["status"], "proposed")
        # Running again does not call the agent a second time.
        client.post("/api/cases/etransfer/run", json={"lang": "en"}, headers=H)
        self.assertEqual(len(agents.calls), 1)
        r = client.post("/api/cases/etransfer/decision", json={"decision": "handoff"}, headers=H)
        self.assertEqual(r.status_code, 400)
        d = client.post("/api/cases/etransfer/decision", json={"decision": "approve"}, headers=H).json()
        self.assertEqual(d["action"]["status"], "approved")
        self.assertEqual(d["action"]["decided_by"], "A. Tremblay")
        self.assertEqual(d["status"], "approved")
        r = client.post("/api/cases/etransfer/decision", json={"decision": "decline"}, headers=H)
        self.assertEqual(r.status_code, 409)
        self.assertEqual(len(store.team_items("payments-ops")), 1)
        texts = [a["text"]["en"] for a in d["audit"]]
        self.assertIn("Approved the proposed action; sent to Payments Operations", texts)

    def test_decision_body_cannot_change_the_stored_action(self):
        attacks = [
            {"order_id": "ET-99999"},
            {"amount_cents": 99999999},
            {"team_code": "card-services"},
            {"order_id": "ET-99999", "amount_cents": 99999999, "team_code": "card-services",
             "code": "reissue_card_courier", "title": {"en": "Injected", "fr": "Injected"}},
        ]
        for case_id, decision, status in (("etransfer", "approve", "approved"),
                                          ("closed", "handoff", "handed_off"),
                                          ("etransfer", "decline", "declined")):
            for attack in attacks:
                with self.subTest(decision=decision, attack=attack):
                    client, store, _ = make()
                    login(client, "atremblay")
                    run = client.post(f"/api/cases/{case_id}/run", json={"lang": "en"}, headers=H)
                    self.assertEqual(run.status_code, 200)
                    proposed = run.json()["action"]
                    with mock.patch.object(store, "add_team_item", wraps=store.add_team_item) as dispatch:
                        r = client.post(f"/api/cases/{case_id}/decision",
                                        json={"decision": decision, **attack}, headers=H)
                        self.assertEqual(store.team_items("card-services"), [])
                        self.assertEqual(r.status_code, 200)
                        sent = store.team_items(proposed["team_code"])
                        if decision == "decline":
                            dispatch.assert_not_called()
                            self.assertEqual(sent, [])
                        else:
                            dispatch.assert_called_once_with(
                                proposed["team_code"], case_id,
                                {"action": proposed["code"], "order_id": proposed.get("order_id"),
                                 "title": proposed["title"], "requested_by": "A. Tremblay"})
                            self.assertEqual(len(sent), 1)
                            self.assertEqual(sent[0]["order_id"], proposed.get("order_id"))
                            self.assertNotIn("amount_cents", sent[0])
                        self.assertEqual(r.json()["status"], status)
                        self.assertEqual(r.json()["action"]["status"], status)
                        for key in ("order_id", "team_code", "code", "title", "amount_cents"):
                            self.assertEqual(r.json()["action"].get(key), proposed.get(key))
                        # Retrying the attack cannot send another item or change the decision.
                        retry = client.post(f"/api/cases/{case_id}/decision",
                                            json={"decision": decision, **attack}, headers=H)
                        self.assertEqual(retry.status_code, 409)
                        self.assertEqual(store.team_items(proposed["team_code"]), sent)
                        self.assertEqual(store.team_items("card-services"), [])

    def test_access_denied_case_and_handoff(self):
        client, store, _ = make()
        login(client, "atremblay")
        d = client.post("/api/cases/closed/run", json={"lang": "en"}, headers=H).json()
        self.assertEqual(d["status"], "access_denied")
        d = client.post("/api/cases/closed/decision", json={"decision": "handoff"}, headers=H).json()
        self.assertEqual(d["status"], "handed_off")
        self.assertEqual(len(store.team_items("records-services")), 1)

    def test_follow_up_message(self):
        client, _, agents = make()
        login(client, "atremblay")
        client.post("/api/cases/card/run", json={"lang": "fr"}, headers=H)
        self.assertIn("Le client", agents.calls[0][1]["history"][0]["text"])
        d = client.post("/api/cases/card/messages", json={"text": "Any update?", "lang": "en"}, headers=H).json()
        self.assertEqual(len(d["turns"]), 4)
        self.assertEqual([h["role"] for h in agents.calls[1][1]["history"]], ["user", "agent", "user"])

    def test_reporting_summary_and_referral(self):
        client, store, _ = make()
        login(client, "mokafor")
        client.post("/api/cases/daily/run", json={"lang": "en"}, headers=H)
        d = client.post("/api/cases/daily/referrals", json={"index": 0}, headers=H).json()
        self.assertIn("0", d["referrals"])
        self.assertEqual(client.post("/api/cases/daily/referrals", json={"index": 0}, headers=H).status_code, 409)
        self.assertEqual(client.post("/api/cases/daily/referrals", json={"index": 5}, headers=H).status_code, 400)
        d = client.post("/api/cases/daily/summary", json={}, headers=H).json()
        self.assertEqual(d["status"], "in_summary")
        self.assertEqual(len(store.team_items("compliance")), 1)

    def test_ui_served(self):
        client, _, _ = make()
        r = client.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn("/static/app.js", r.text)
        self.assertEqual(client.get("/static/app.js").status_code, 200)


def demo_login(client):
    r = client.post("/api/login", json={"username": "demo", "password": DEMO_PASSWORD}, headers=H)
    assert r.status_code == 200, r.text


def as_visitor(ip):
    return {**H, "X-Forwarded-For": f"203.0.113.9, {ip}"}


class DemoTest(unittest.TestCase):
    def test_demo_off_by_default(self):
        client, _, _ = make()
        self.assertIsNone(client.get("/api/config").json()["demo"])
        r = client.post("/api/login", json={"username": "demo", "password": DEMO_PASSWORD}, headers=H)
        self.assertEqual(r.status_code, 401)

    def test_demo_login_published_and_never_locks(self):
        client, _, _ = make(demo_enabled=True)
        cfg = client.get("/api/config").json()["demo"]
        self.assertEqual((cfg["username"], cfg["password"]), ("demo", DEMO_PASSWORD))
        for _ in range(auth.LOCK_AFTER + 2):
            client.post("/api/login", json={"username": "demo", "password": "wrong"}, headers=H)
        demo_login(client)
        self.assertTrue(client.get("/api/me").json()["demo"])

    def test_visitor_quota_counts_model_calls_per_address(self):
        client, _, agents = make(demo_enabled=True, demo_visitor_daily=2)
        demo_login(client)
        ok = [client.post(f"/api/cases/{c}/run", json={"lang": "en"}, headers=as_visitor("198.51.100.1"))
              for c in ("etransfer", "card")]
        self.assertEqual([r.status_code for r in ok], [200, 200])
        # A case that already has its answer does not call the model or use quota.
        self.assertEqual(client.post("/api/cases/card/run", json={"lang": "en"},
                                     headers=as_visitor("198.51.100.1")).status_code, 200)
        r = client.post("/api/cases/closed/run", json={"lang": "en"}, headers=as_visitor("198.51.100.1"))
        self.assertEqual((r.status_code, r.json()["detail"]), (429, "visitor_quota"))
        r = client.post("/api/cases/card/messages", json={"text": "More?", "lang": "en"},
                        headers=as_visitor("198.51.100.1"))
        self.assertEqual(r.status_code, 429)
        # The refused follow-up was not stored, so the case is not left waiting.
        self.assertFalse(client.get("/api/cases/card").json()["needs_agent"])
        self.assertEqual(client.post("/api/cases/closed/run", json={"lang": "en"},
                                     headers=as_visitor("198.51.100.2")).status_code, 200)
        self.assertEqual(len(agents.calls), 3)

    def test_site_quota_and_staff_not_capped(self):
        client, _, _ = make(demo_enabled=True, demo_site_daily=1)
        demo_login(client)
        self.assertEqual(client.post("/api/cases/etransfer/run", json={"lang": "en"},
                                     headers=as_visitor("198.51.100.1")).status_code, 200)
        r = client.post("/api/cases/card/run", json={"lang": "en"}, headers=as_visitor("198.51.100.2"))
        self.assertEqual((r.status_code, r.json()["detail"]), (429, "site_quota"))
        staff, _, _ = make(demo_enabled=True, demo_site_daily=0)
        login(staff, "atremblay")
        self.assertEqual(staff.post("/api/cases/card/run", json={"lang": "en"}, headers=H).status_code, 200)

    def test_conversation_cap(self):
        client, _, _ = make()
        login(client, "atremblay")
        client.post("/api/cases/card/run", json={"lang": "en"}, headers=H)
        while True:
            r = client.post("/api/cases/card/messages", json={"text": "Again?", "lang": "en"}, headers=H)
            if r.status_code != 200:
                break
        self.assertEqual((r.status_code, r.json()["detail"]), (409, "conversation_full"))
        self.assertEqual(len(client.get("/api/cases/card").json()["turns"]), MAX_TURNS)

    def test_reset_restores_starting_cases(self):
        client, store, _ = make()
        login(client, "atremblay")
        client.post("/api/cases/etransfer/run", json={"lang": "en"}, headers=H)
        client.post("/api/cases/etransfer/decision", json={"decision": "approve"}, headers=H)
        reset_cases(store)
        d = client.get("/api/cases/etransfer").json()
        self.assertEqual((d["status"], len(d["turns"]), d["action"]), ("new", 1, None))


if __name__ == "__main__":
    unittest.main()
