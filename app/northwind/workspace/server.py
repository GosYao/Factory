"""Workspace service: the staff-facing UI and API.

It signs staff in, stores cases and the audit trail, and calls the agents.
It has no access to the customer datasets or to Bedrock; only the agents do.
"""
from __future__ import annotations

import logging
import threading
import time
from pathlib import Path
from typing import Any, Literal

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from ..settings import Settings
from . import auth
from .store import Store, now_iso

log = logging.getLogger("northwind.workspace")
STATIC = Path(__file__).parent / "static"
CSRF_HEADER = "x-nw-csrf"
AGENTS = ("support", "reporting")

CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
       "font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")


class AgentClient:
    def __init__(self, settings: Settings):
        import httpx

        self.urls = {"support": settings.support_agent_url, "reporting": settings.reporting_agent_url}
        self.headers = {"Authorization": f"Bearer {settings.agent_token}"}
        self.http = httpx.Client(timeout=settings.agent_timeout_seconds)

    def respond(self, agent: str, payload: dict) -> dict:
        r = self.http.post(f"{self.urls[agent]}/v1/respond", json=payload, headers=self.headers)
        if r.status_code >= 400:
            raise RuntimeError(f"agent returned {r.status_code}")
        return r.json()

    def access(self, agent: str) -> dict:
        r = self.http.get(f"{self.urls[agent]}/v1/access", headers=self.headers, timeout=15)
        r.raise_for_status()
        return r.json()


class LoginBody(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class RunBody(BaseModel):
    lang: Literal["en", "fr"] = "en"


class MessageBody(BaseModel):
    text: str = Field(min_length=1, max_length=2000)
    lang: Literal["en", "fr"] = "en"


class DecisionBody(BaseModel):
    decision: Literal["approve", "decline", "handoff"]


class ReferralBody(BaseModel):
    index: int = Field(ge=0, le=50)


def _public_user(u: dict) -> dict:
    return {k: u.get(k) for k in ("username", "display_name", "initials", "staff_id", "title", "agents")}


def create_app(settings: Settings, store: Store, agents: Any) -> FastAPI:
    app = FastAPI(title="northwind-workspace", docs_url=None, redoc_url=None, openapi_url=None)
    limiter = auth.RateLimiter()
    case_locks: dict[str, threading.Lock] = {}
    locks_guard = threading.Lock()

    def case_lock(case_id: str) -> threading.Lock:
        with locks_guard:
            return case_locks.setdefault(case_id, threading.Lock())

    @app.middleware("http")
    async def headers(request: Request, call_next):
        path = request.url.path
        if path.startswith("/api/") and request.method not in {"GET", "HEAD", "OPTIONS"}:
            if request.headers.get(CSRF_HEADER) != "1":
                return JSONResponse({"detail": "missing request header"}, status_code=403)
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        if settings.cookie_secure:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if path.startswith("/api/") or path == "/":
            response.headers["Cache-Control"] = "no-store"
        return response

    def client_ip(request: Request) -> str:
        # The ALB appends the caller's address last; earlier entries are client-supplied.
        fwd = request.headers.get("x-forwarded-for", "")
        return fwd.split(",")[-1].strip() if fwd else (request.client.host if request.client else "unknown")

    def current_user(request: Request) -> dict:
        token = request.cookies.get(auth.COOKIE)
        if not token:
            raise HTTPException(status_code=401, detail="sign in required")
        h = auth.token_hash(token)
        session = store.session(h)
        if not session or int(session.get("expires", 0)) < time.time():
            raise HTTPException(status_code=401, detail="session expired")
        user = store.user(session["username"])
        if not user or user.get("disabled"):
            raise HTTPException(status_code=401, detail="sign in required")
        user["_session"] = h
        return user

    def load_case(case_id: str, user: dict) -> dict:
        case = store.case(case_id)
        if not case or case["meta"]["agent"] not in (user.get("agents") or []):
            raise HTTPException(status_code=404, detail="case not found")
        return case

    # health ----------------------------------------------------------------
    @app.get("/healthz")
    def healthz() -> dict:
        return {"ok": True}

    @app.get("/readyz")
    def readyz() -> dict:
        try:
            store.ping()
        except Exception:  # noqa: BLE001
            log.exception("store not reachable")
            raise HTTPException(status_code=503, detail="store unavailable") from None
        return {"ok": True}

    # auth -------------------------------------------------------------------
    @app.post("/api/login")
    def login(body: LoginBody, request: Request, response: Response) -> dict:
        if not limiter.allow(client_ip(request)):
            raise HTTPException(status_code=429, detail="too many attempts")
        username = body.username.strip().lower()
        user = store.user(username)
        now = time.time()
        if user and int(user.get("locked_until", 0)) > now:
            auth.verify_password(body.password, None)
            raise HTTPException(status_code=423, detail="account temporarily locked")
        if not user or user.get("disabled") or not auth.verify_password(body.password, user.get("password_hash")):
            if user:
                store.record_failure(username, now, auth.LOCK_AFTER, auth.LOCK_SECONDS)
            log.info('{"event":"login_failed"}')
            raise HTTPException(status_code=401, detail="invalid username or password")
        store.record_success(username)
        token, h = auth.new_token()
        expires = int(now + settings.session_hours * 3600)
        store.create_session(h, username, expires)
        response.set_cookie(auth.COOKIE, token, max_age=settings.session_hours * 3600, httponly=True,
                            secure=settings.cookie_secure, samesite="strict", path="/")
        log.info('{"event":"login","user":"%s"}', username)
        return _public_user(user)

    @app.post("/api/logout")
    def logout(request: Request, response: Response) -> dict:
        token = request.cookies.get(auth.COOKIE)
        if token:
            store.delete_session(auth.token_hash(token))
        response.delete_cookie(auth.COOKIE, path="/")
        return {"ok": True}

    @app.get("/api/me")
    def me(user: dict = Depends(current_user)) -> dict:
        return _public_user(user)

    # cases ------------------------------------------------------------------
    @app.get("/api/cases")
    def list_cases(agent: str, user: dict = Depends(current_user)) -> list[dict]:
        if agent not in (user.get("agents") or []):
            raise HTTPException(status_code=403, detail="not permitted")
        out = []
        for row in store.queue(agent):
            m, e = row["meta"], row["entry"]
            out.append({"id": m["id"], "title": m["title"], "status": e.get("status", "new"),
                        "status_count": e.get("status_count", 0), "created_at": m.get("created_at"),
                        "customer": {k: (m.get("customer") or {}).get(k) for k in ("name", "language")}
                        if m.get("customer") else None, "sub": m.get("sub"), "cadence": m.get("cadence")})
        return out

    def detail(case: dict, status: dict | None) -> dict:
        turns = case["turns"]
        needs_agent = bool(turns) and turns[-1]["role"] == "user"
        return {
            "case": case["meta"],
            "status": (status or {}).get("status", "new"),
            "turns": [{k: t.get(k) for k in ("n", "role", "actor", "created_at", "text", "lang", "response")}
                      for t in turns],
            "action": case["action"],
            "summary": case["summary"],
            "referrals": {str(k): v for k, v in case["referrals"].items()},
            "audit": [{k: a.get(k) for k in ("at", "actor", "text", "kind")} for a in case["audit"]],
            "needs_agent": needs_agent,
        }

    @app.get("/api/cases/{case_id}")
    def get_case(case_id: str, user: dict = Depends(current_user)) -> dict:
        case = load_case(case_id, user)
        return detail(case, store.queue_status(case["meta"]["agent"], case_id))

    @app.post("/api/cases/{case_id}/open")
    def open_case(case_id: str, user: dict = Depends(current_user)) -> dict:
        case = load_case(case_id, user)
        recent = [a for a in case["audit"] if a.get("kind") == "open" and a.get("actor") == user["display_name"]]
        if not recent or recent[-1]["at"] < _minutes_ago(30):
            store.add_audit(case_id, user["display_name"], {"en": "Opened the case", "fr": "A ouvert le dossier"},
                            kind="open")
        return {"ok": True}

    def history(case: dict, lang: str) -> list[dict]:
        out = []
        for t in case["turns"]:
            if t["role"] == "user":
                text = t.get("text") or {}
                out.append({"role": "user", "text": text.get(lang) or text.get("en") or text.get("orig") or ""})
            elif t.get("response"):
                out.append({"role": "agent", "text": t["response"]["answer"].get(lang) or t["response"]["answer"]["en"]})
        return out

    def run_agent(case_id: str, user: dict, lang: str) -> dict:
        with case_lock(case_id):
            case = load_case(case_id, user)
            if not case["turns"] or case["turns"][-1]["role"] != "user":
                return case
            meta = case["meta"]
            agent = meta["agent"]
            payload = {"case": {k: meta.get(k) for k in ("id", "title", "scope", "customer")},
                       "history": history(case, lang)}
            try:
                resp = agents.respond(agent, payload)
            except Exception:  # noqa: BLE001
                log.exception("agent call failed for case %s", case_id)
                raise HTTPException(status_code=502, detail="The agent did not respond. Try again.") from None
            number = case["turns"][-1]["n"] + 1
            if not store.add_turn(case_id, number, "agent", f"{agent}-agent", response=resp):
                return store.case(case_id)
            for entry in resp.get("audit", []):
                store.add_audit(case_id, entry["actor"], entry["text"], kind="agent")
            action = resp.get("proposed_action")
            if action:
                store.propose(case_id, number, action)
            store.set_status(agent, case_id, *_status_after(resp, action))
            return store.case(case_id)

    @app.post("/api/cases/{case_id}/run")
    def run(case_id: str, body: RunBody, user: dict = Depends(current_user)) -> dict:
        case = run_agent(case_id, user, body.lang)
        return detail(case, store.queue_status(case["meta"]["agent"], case_id))

    @app.post("/api/cases/{case_id}/messages")
    def message(case_id: str, body: MessageBody, user: dict = Depends(current_user)) -> dict:
        with case_lock(case_id):
            case = load_case(case_id, user)
            if case["turns"] and case["turns"][-1]["role"] == "user":
                raise HTTPException(status_code=409, detail="the agent is still answering")
            number = (case["turns"][-1]["n"] + 1) if case["turns"] else 1
            text = body.text.strip()
            if not store.add_turn(case_id, number, "user", user["display_name"], text={"orig": text}, lang=body.lang):
                raise HTTPException(status_code=409, detail="conflict, reload the case")
            store.add_audit(case_id, user["display_name"], {"en": "Asked a follow-up question",
                                                            "fr": "A posé une question de suivi"})
        case = run_agent(case_id, user, body.lang)
        return detail(case, store.queue_status(case["meta"]["agent"], case_id))

    @app.post("/api/cases/{case_id}/decision")
    def decide(case_id: str, body: DecisionBody, user: dict = Depends(current_user)) -> dict:
        case = load_case(case_id, user)
        if case["meta"]["agent"] != "support":
            raise HTTPException(status_code=400, detail="no decision for this case")
        action = case["action"]
        if not action or action.get("status") != "proposed":
            raise HTTPException(status_code=409, detail="nothing waiting for a decision")
        kind = action.get("kind")
        if (body.decision == "handoff") != (kind == "handoff"):
            raise HTTPException(status_code=400, detail="decision does not match the proposed action")
        status = {"approve": "approved", "decline": "declined", "handoff": "handed_off"}[body.decision]
        at = now_iso()
        if not store.decide(case_id, action["sk"], status, user["display_name"], at):
            raise HTTPException(status_code=409, detail="already decided")
        team = action["team"]
        if body.decision == "approve":
            text = {"en": f"Approved the proposed action; sent to {team['en']}",
                    "fr": f"A approuvé l'action proposée; transmise à : {team['fr']}"}
        elif body.decision == "handoff":
            text = {"en": f"Handed the request to {team['en']}", "fr": f"A transféré la demande à : {team['fr']}"}
        else:
            text = {"en": "Declined the proposed action", "fr": "A refusé l'action proposée"}
        if body.decision != "decline":
            store.add_team_item(action["team_code"], case_id, {"action": action["code"], "order_id": action.get("order_id"),
                                                               "title": action["title"], "requested_by": user["display_name"]})
        store.add_audit(case_id, user["display_name"], text, at=at)
        store.set_status("support", case_id, status)
        case = store.case(case_id)
        return detail(case, store.queue_status("support", case_id))

    def latest_visuals(case: dict) -> dict:
        for t in reversed(case["turns"]):
            if t.get("response"):
                return t["response"].get("visuals") or {}
        return {}

    @app.post("/api/cases/{case_id}/summary")
    def add_summary(case_id: str, user: dict = Depends(current_user)) -> dict:
        case = load_case(case_id, user)
        visuals = latest_visuals(case)
        if case["meta"]["agent"] != "reporting" or not visuals.get("bars"):
            raise HTTPException(status_code=400, detail="nothing to add")
        at = now_iso()
        if not store.add_summary(case_id, user["display_name"], at, {"title": case["meta"]["title"],
                                                                     "totals": visuals.get("totals")}):
            raise HTTPException(status_code=409, detail="already in the summary")
        store.add_audit(case_id, user["display_name"], {"en": "Added the result to the daily summary",
                                                        "fr": "A ajouté le résultat au sommaire quotidien"}, at=at)
        store.set_status("reporting", case_id, "in_summary")
        return detail(store.case(case_id), store.queue_status("reporting", case_id))

    @app.post("/api/cases/{case_id}/referrals")
    def refer(case_id: str, body: ReferralBody, user: dict = Depends(current_user)) -> dict:
        case = load_case(case_id, user)
        flags = latest_visuals(case).get("flags") or []
        if case["meta"]["agent"] != "reporting" or body.index >= len(flags):
            raise HTTPException(status_code=400, detail="no such flag")
        ref, text, rule = flags[body.index]
        at = now_iso()
        if not store.refer(case_id, body.index, ref, user["display_name"], at):
            raise HTTPException(status_code=409, detail="already sent")
        store.add_team_item("compliance", case_id, {"ref": ref, "rule": rule, "description": text,
                                                    "requested_by": user["display_name"]})
        store.add_audit(case_id, user["display_name"],
                        {"en": f"Sent a flagged pattern to a compliance analyst: {ref}",
                         "fr": f"A envoyé une tendance signalée à un analyste de la conformité : {ref}"}, at=at)
        return detail(store.case(case_id), store.queue_status("reporting", case_id))

    @app.get("/api/access")
    def access(agent: str, user: dict = Depends(current_user)) -> dict:
        if agent not in (user.get("agents") or []):
            raise HTTPException(status_code=403, detail="not permitted")
        try:
            return agents.access(agent)
        except Exception:  # noqa: BLE001
            log.exception("access check failed")
            raise HTTPException(status_code=502, detail="live access check unavailable") from None

    # UI -------------------------------------------------------------------
    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(STATIC / "index.html")

    app.mount("/static", StaticFiles(directory=STATIC), name="static")
    return app


def _minutes_ago(n: int) -> str:
    from datetime import datetime, timedelta, timezone

    return (datetime.now(timezone.utc) - timedelta(minutes=n)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _status_after(resp: dict, action: dict | None) -> tuple[str, int]:
    if resp.get("agent") == "reporting":
        flags = (resp.get("visuals") or {}).get("flags") or []
        return ("flagged", len(flags)) if flags else ("ready", 0)
    if action and action.get("kind") == "handoff" and resp.get("denied"):
        return "access_denied", 0
    if action:
        return "needs_approval", 0
    if resp.get("denied"):
        return "access_denied", 0
    return "answered", 0


def build() -> FastAPI:
    import boto3
    from botocore.config import Config

    from .store import DynamoTable

    settings = Settings()
    cfg = Config(region_name=settings.region, retries={"max_attempts": 4, "mode": "standard"},
                 connect_timeout=5, read_timeout=10)
    table = boto3.resource("dynamodb", config=cfg).Table(settings.workspace_table)
    return create_app(settings, Store(DynamoTable(table)), AgentClient(settings))
