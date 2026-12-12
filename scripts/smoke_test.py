"""End-to-end check of a deployed NorthWind workspace, through its public URL.

    AWS_PROFILE=demo-admin python scripts/smoke_test.py http://<alb-host>

It signs in as the synthetic staff (passwords read from Secrets Manager, never
printed), runs every starting case against the live agents and Bedrock, and
checks the answers, the IAM denial, approvals and the live access panel.
The cases must be fresh: run ``scripts/seed.py --workspace --reset-cases``
before and after.
"""
from __future__ import annotations

import json
import sys
import time
from typing import Any

import boto3
import httpx

SECRET = "northwind/staff-initial-credentials"
CSRF = {"X-NW-CSRF": "1"}
failures: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail and not ok else ""))
    if not ok:
        failures.append(name)


def session(base: str, user: str, password: str) -> httpx.Client:
    c = httpx.Client(base_url=base, timeout=130, follow_redirects=False)
    r = c.post("/api/login", json={"username": user, "password": password}, headers=CSRF)
    check(f"login {user}", r.status_code == 200, f"{r.status_code}")
    return c


def run(c: httpx.Client, case: str, lang: str = "en") -> dict[str, Any]:
    c.post(f"/api/cases/{case}/open", headers=CSRF)
    t = time.monotonic()
    r = c.post(f"/api/cases/{case}/run", json={"lang": lang}, headers=CSRF)
    check(f"run {case} ({lang})", r.status_code == 200, f"{r.status_code} {r.text[:200]}")
    body = r.json() if r.status_code == 200 else {}
    print(f"      {case}: {time.monotonic() - t:.1f}s, status={body.get('status')}")
    return body


def last_response(body: dict[str, Any]) -> dict[str, Any]:
    for t in reversed(body.get("turns", [])):
        if t.get("response"):
            response: dict[str, Any] = t["response"]
            return response
    return {}


def facts(resp: dict[str, Any], lang: str = "en") -> dict[str, Any]:
    return {f["label"][lang]: f["value"][lang] for f in resp.get("facts", [])}


def main(base: str) -> int:
    base = base.rstrip("/")
    pw = json.loads(boto3.client("secretsmanager", region_name="ca-central-1")
                    .get_secret_value(SecretId=SECRET)["SecretString"])

    anon = httpx.Client(base_url=base, timeout=30)
    check("healthz", anon.get("/healthz").status_code == 200)
    index = anon.get("/")
    check("index served with CSP", index.status_code == 200 and "default-src 'self'" in index.headers.get("content-security-policy", ""))
    check("api requires sign-in", anon.get("/api/me").status_code == 401)
    check("mutations require CSRF header", anon.post("/api/login", json={"username": "x", "password": "y"}).status_code == 403)
    check("wrong password rejected", anon.post("/api/login", json={"username": "nobody", "password": "wrong"},
                                               headers=CSRF).status_code == 401)

    # Support analyst: support cases only.
    s = session(base, "atremblay", pw["atremblay"])
    check("support user cannot list reporting cases", s.get("/api/cases", params={"agent": "reporting"}).status_code == 403)
    check("support user cannot open reporting case", s.get("/api/cases/daily").status_code == 404)
    acc = s.get("/api/access", params={"agent": "support"}).json()
    obs = {d["name"]: d["observed"] for d in acc.get("datasets", [])}
    check("support role is northwind-support-agent", acc.get("iam_role") == "northwind-support-agent", str(acc.get("iam_role")))
    check("support: orders readable, archive denied by IAM", obs == {"customer-orders": True, "customer-archive": False}, str(obs))
    check("support: no drift", acc.get("drift") == [], str(acc.get("drift")))

    body = run(s, "etransfer")
    resp = last_response(body)
    f = facts(resp)
    check("e-Transfer facts from DynamoDB", f.get("Amount") == "$1,250.00 CAD" and f.get("Expires") == "Dec 28, 2026", str(f))
    check("e-Transfer proposes cancellation", (resp.get("proposed_action") or {}).get("team", {}).get("en") == "Payments Operations",
          str(resp.get("proposed_action")))
    r = s.post("/api/cases/etransfer/decision", json={"decision": "approve"}, headers=CSRF)
    check("approve e-Transfer action", r.status_code == 200 and r.json().get("status") == "approved", f"{r.status_code}")
    check("second approval rejected", s.post("/api/cases/etransfer/decision", json={"decision": "approve"},
                                             headers=CSRF).status_code == 409)

    body = run(s, "card", "fr")
    resp = last_response(body)
    check("card answered in French", (resp.get("draft_reply") or {}).get("language") == "fr" and "État" in facts(resp, "fr"),
          str(facts(resp, "fr")))
    check("card proposes courier reissue", (resp.get("proposed_action") or {}).get("team_code") == "card-services")

    body = run(s, "closed")
    resp = last_response(body)
    check("closed-account lookup denied by IAM", resp.get("denied") == "customer-archive", str(resp.get("denied")))
    check("denied lookup read no data", resp.get("facts") == [], str(resp.get("facts")))
    check("closed case status access_denied", body.get("status") == "access_denied", str(body.get("status")))
    r = s.post("/api/cases/closed/decision", json={"decision": "handoff"}, headers=CSRF)
    check("hand off to Records team", r.status_code == 200 and r.json().get("status") == "handed_off", f"{r.status_code}")

    # Reporting analyst.
    m = session(base, "mokafor", pw["mokafor"])
    check("reporting user cannot open support case", m.get("/api/cases/etransfer").status_code == 404)
    acc = m.get("/api/access", params={"agent": "reporting"}).json()
    obs = {d["name"]: d["observed"] for d in acc.get("datasets", [])}
    check("reporting role is northwind-reporting-agent", acc.get("iam_role") == "northwind-reporting-agent", str(acc.get("iam_role")))
    check("reporting: both datasets readable", obs == {"customer-orders": True, "customer-archive": True}, str(obs))

    body = run(m, "late")
    blob = json.dumps(last_response(body))
    check("late-card report figures", "38" in blob and ("1,412" in blob or "1412" in blob))
    body = run(m, "daily")
    resp = last_response(body)
    tiles = [t[0] for t in (resp.get("visuals") or {}).get("tiles", [])]
    check("daily summary tiles", tiles == [1284, 46, 11, 3], str(tiles))
    check("daily summary flags", len((resp.get("visuals") or {}).get("flags", [])) == 3)
    r = m.post("/api/cases/daily/referrals", json={"index": 0}, headers=CSRF)
    check("refer flag to compliance", r.status_code == 200)
    r = m.post("/api/cases/late/summary", headers=CSRF)
    check("add late report to daily summary", r.status_code == 200, f"{r.status_code} {r.text[:120]}")

    r = m.post("/api/cases/daily/messages", json={"text": "Which of the flags is largest by amount?", "lang": "en"},
               headers=CSRF)
    check("follow-up question answered", r.status_code == 200 and r.json()["turns"][-1]["role"] == "agent", f"{r.status_code}")

    s.post("/api/logout", headers=CSRF)
    check("logout ends session", s.get("/api/me").status_code == 401)

    print(f"\n{'OK' if not failures else 'FAILED'}: {len(failures)} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
