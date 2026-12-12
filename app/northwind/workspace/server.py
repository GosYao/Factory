"""Workspace service: the staff-facing UI and API.

It signs staff in, stores cases and the audit trail, and calls the agents.
It has no access to the customer datasets or to Bedrock; only the agents do.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from ..settings import TORONTO, Settings
from ..synthetic import DEMO_ACCOUNT, DEMO_PASSWORD
from . import auth
from .store import Store, now_iso

if TYPE_CHECKING:
    from starlette.middleware.base import RequestResponseEndpoint

log = logging.getLogger("northwind.workspace")
STATIC = Path(__file__).parent / "static"
CSRF_HEADER = "x-nw-csrf"
AGENTS = ("support", "reporting")
# Agent history is capped at 40 turns; stop follow-ups well before that.
MAX_TURNS = 20

CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
       "font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")


class AgentClient:
    def __init__(self, settings: Settings):
        import httpx

        self.urls = {"support": settings.support_agent_url, "reporting": settings.reporting_agent_url}
        self.headers = {"Authorization": f"Bearer {settings.agent_token}"}
        self.http = httpx.Client(timeout=settings.agent_timeout_seconds)

    def respond(self, agent: str, payload: dict[str, Any]) -> dict[str, Any]:
        r = self.http.post(f"{self.urls[agent]}/v1/respond", json=payload, headers=self.headers)
        if r.status_code >= 400:
            raise RuntimeError(f"agent returned {r.status_code}")
        body: dict[str, Any] = r.json()
        return body

    def access(self, agent: str) -> dict[str, Any]:
        r = self.http.get(f"{self.urls[agent]}/v1/access", headers=self.headers, timeout=15)
        r.raise_for_status()
        body: dict[str, Any] = r.json()
        return body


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


def _public_user(u: dict[str, Any]) -> dict[str, Any]:
    return {k: u.get(k) for k in ("username", "display_name", "initials", "staff_id", "title", "agents", "demo")}


def create_case_app(settings: Settings, store: Store) -> FastAPI:
    """Case lookup only, served on a separate cluster-internal listener."""
    app = FastAPI(title="northwind-workspace-cases", docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def headers(request: Request, call_next: RequestResponseEndpoint) -> Response:
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.get("/internal/v1/cases/{agent}/{case_id}")
    def agent_case(agent: str, case_id: str, authorization: str = Header(default="")) -> dict[str, Any]:
        expected = f"Bearer {settings.agent_token}"
        if not settings.agent_token or not hmac.compare_digest(authorization.encode(), expected.encode()):
            raise HTTPException(status_code=401, detail="unauthorized")
        meta = store.case_meta(case_id)
        if agent not in AGENTS or not meta or meta.get("agent") != agent:
            raise HTTPException(status_code=404, detail="case not found")
        return {k: meta.get(k) for k in ("id", "title", "scope", "customer")}

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        return {"ok": True}

    @app.get("/readyz")
    def readyz() -> dict[str, Any]:
        try:
            store.ping()
        except Exception:  # noqa: BLE001
            log.exception("store not reachable")
            raise HTTPException(status_code=503, detail="store unavailable") from None
        return {"ok": True}

    return app


def create_app(settings: Settings, store: Store, agents: Any) -> FastAPI:
    app = FastAPI(title="northwind-workspace", docs_url=None, redoc_url=None, openapi_url=None)
    limiter = auth.RateLimiter()
    case_locks: dict[str, threading.Lock] = {}
    locks_guard = threading.Lock()

    def case_lock(case_id: str) -> threading.Lock:
        with locks_guard:
            return case_locks.setdefault(case_id, threading.Lock())

    @app.middleware("http")
    async def headers(request: Request, call_next: RequestResponseEndpoint) -> Response:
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
        if path.startswith(("/api/", "/internal/")) or path == "/":
            response.headers["Cache-Control"] = "no-store"
        return response

    def client_ip(request: Request) -> str:
        # The ALB appends the caller's address last; earlier entries are client-supplied.
        fwd = request.headers.get("x-forwarded-for", "")
        return fwd.split(",")[-1].strip() if fwd else (request.client.host if request.client else "unknown")

    def current_user(request: Request) -> dict[str, Any]:
        token = request.cookies.get(auth.COOKIE)
        if not token:
            raise HTTPException(status_code=401, detail="sign in required")
        h = auth.token_hash(token)
        session = store.session(h)
        if not session or int(session.get("expires", 0)) < time.time():
            raise HTTPException(status_code=401, detail="session expired")
        user = store.user(session["username"])
        if not user or user.get("disabled") or (user.get("demo") and not settings.demo_enabled):
            raise HTTPException(status_code=401, detail="sign in required")
        user["_session"] = h
        return user

    def load_case(case_id: str, user: dict[str, Any]) -> dict[str, Any]:
        case = store.case(case_id)
        if not case or case["meta"]["agent"] not in (user.get("agents") or []):
            raise HTTPException(status_code=404, detail="case not found")
        return case

    def reload_case(case_id: str) -> dict[str, Any]:
        case = store.case(case_id)
        assert case is not None, f"case {case_id} disappeared during the request"
        return case

    # health ----------------------------------------------------------------
    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        return {"ok": True}

    @app.get("/readyz")
    def readyz() -> dict[str, Any]:
        try:
            store.ping()
        except Exception:  # noqa: BLE001
            log.exception("store not reachable")
            raise HTTPException(status_code=503, detail="store unavailable") from None
        return {"ok": True}

    # auth -------------------------------------------------------------------
    @app.post("/api/login")
    def login(body: LoginBody, request: Request, response: Response) -> dict[str, Any]:
        if not limiter.allow(client_ip(request)):
            raise HTTPException(status_code=429, detail="too many attempts")
        username = body.username.strip().lower()
        user = store.user(username)
        if user and user.get("demo") and not settings.demo_enabled:
            user = None
        now = time.time()
        # The demo password is public, so locking that account would only let
        # anyone lock everyone else out of it.
        if user and not user.get("demo") and int(user.get("locked_until", 0)) > now:
            auth.verify_password(body.password, None)
            raise HTTPException(status_code=423, detail="account temporarily locked")
        if not user or user.get("disabled") or not auth.verify_password(body.password, user.get("password_hash")):
            if user and not user.get("demo"):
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
    def logout(request: Request, response: Response) -> dict[str, Any]:
        token = request.cookies.get(auth.COOKIE)
        if token:
            store.delete_session(auth.token_hash(token))
        response.delete_cookie(auth.COOKIE, path="/")
        return {"ok": True}

    @app.get("/api/config")
    def config() -> dict[str, Any]:
        demo = {"username": DEMO_ACCOUNT["username"], "password": DEMO_PASSWORD,
                "visitor_daily": settings.demo_visitor_daily} if settings.demo_enabled else None
        return {"demo": demo}

    @app.get("/api/me")
    def me(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        return _public_user(user)

    # cases ------------------------------------------------------------------
    @app.get("/api/cases")
    def list_cases(agent: str, user: dict[str, Any] = Depends(current_user)) -> list[dict[str, Any]]:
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

    def detail(case: dict[str, Any], status: dict[str, Any] | None) -> dict[str, Any]:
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
    def get_case(case_id: str, user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        case = load_case(case_id, user)
        return detail(case, store.queue_status(case["meta"]["agent"], case_id))

    @app.post("/api/cases/{case_id}/open")
    def open_case(case_id: str, user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        case = load_case(case_id, user)
        recent = [a for a in case["audit"] if a.get("kind") == "open" and a.get("actor") == user["display_name"]]
        if not recent or recent[-1]["at"] < _minutes_ago(30):
            store.add_audit(case_id, user["display_name"], {"en": "Opened the case", "fr": "A ouvert le dossier"},
                            kind="open")
        return {"ok": True}

    def history(case: dict[str, Any], lang: str) -> list[dict[str, Any]]:
        out = []
        for t in case["turns"]:
            if t["role"] == "user":
                text = t.get("text") or {}
                out.append({"role": "user", "text": text.get(lang) or text.get("en") or text.get("orig") or ""})
            elif t.get("response"):
                out.append({"role": "agent", "text": t["response"]["answer"].get(lang) or t["response"]["answer"]["en"]})
        return out

    def charge(user: dict[str, Any], request: Request) -> None:
        """Count one model call against the demo caps. Staff accounts are not capped."""
        if not user.get("demo"):
            return
        day = datetime.now(TORONTO).date().isoformat()
        ttl = int(time.time()) + 2 * 86400
        # Keyed by a hash so the table never holds visitor addresses.
        visitor = hashlib.sha256(f"{day}|{client_ip(request)}".encode()).hexdigest()[:24]
        if not store.consume(f"demo-visitor#{day}#{visitor}", settings.demo_visitor_daily, ttl):
            raise HTTPException(status_code=429, detail="visitor_quota")
        if not store.consume(f"demo-site#{day}", settings.demo_site_daily, ttl):
            log.warning('{"event":"demo_site_quota_reached","day":"%s"}', day)
            raise HTTPException(status_code=429, detail="site_quota")

    def run_agent(case_id: str, user: dict[str, Any], lang: str, before_call: Any = None) -> dict[str, Any]:
        with case_lock(case_id):
            case = load_case(case_id, user)
            if not case["turns"] or case["turns"][-1]["role"] != "user":
                return case
            meta = case["meta"]
            agent = meta["agent"]
            payload = {"case": {k: meta.get(k) for k in ("id", "title", "scope", "customer")},
                       "history": history(case, lang)}
            if before_call:
                before_call()
            try:
                resp = agents.respond(agent, payload)
            except Exception:  # noqa: BLE001
                log.exception("agent call failed for case %s", case_id)
                raise HTTPException(status_code=502, detail="The agent did not respond. Try again.") from None
            number = case["turns"][-1]["n"] + 1
            if not store.add_turn(case_id, number, "agent", f"{agent}-agent", response=resp):
                return reload_case(case_id)
            for entry in resp.get("audit", []):
                store.add_audit(case_id, entry["actor"], entry["text"], kind="agent")
            action = resp.get("proposed_action")
            if action:
                store.propose(case_id, number, action)
            store.set_status(agent, case_id, *_status_after(resp, action))
            return reload_case(case_id)

    @app.post("/api/cases/{case_id}/run")
    def run(case_id: str, body: RunBody, request: Request, user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        case = run_agent(case_id, user, body.lang, before_call=lambda: charge(user, request))
        return detail(case, store.queue_status(case["meta"]["agent"], case_id))

    @app.post("/api/cases/{case_id}/messages")
    def message(case_id: str, body: MessageBody, request: Request, user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        with case_lock(case_id):
            case = load_case(case_id, user)
            if case["turns"] and case["turns"][-1]["role"] == "user":
                raise HTTPException(status_code=409, detail="the agent is still answering")
            if len(case["turns"]) >= MAX_TURNS:
                raise HTTPException(status_code=409, detail="conversation_full")
            charge(user, request)
            number = (case["turns"][-1]["n"] + 1) if case["turns"] else 1
            text = body.text.strip()
            if not store.add_turn(case_id, number, "user", user["display_name"], text={"orig": text}, lang=body.lang):
                raise HTTPException(status_code=409, detail="conflict, reload the case")
            store.add_audit(case_id, user["display_name"], {"en": "Asked a follow-up question",
                                                            "fr": "A posé une question de suivi"})
        case = run_agent(case_id, user, body.lang)
        return detail(case, store.queue_status(case["meta"]["agent"], case_id))

    @app.post("/api/cases/{case_id}/decision")
    def decide(case_id: str, body: DecisionBody, user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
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
        case = reload_case(case_id)
        return detail(case, store.queue_status("support", case_id))

    def latest_visuals(case: dict[str, Any]) -> dict[str, Any]:
        for t in reversed(case["turns"]):
            if t.get("response"):
                return t["response"].get("visuals") or {}
        return {}

    @app.post("/api/cases/{case_id}/summary")
    def add_summary(case_id: str, user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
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
        return detail(reload_case(case_id), store.queue_status("reporting", case_id))

    @app.post("/api/cases/{case_id}/referrals")
    def refer(case_id: str, body: ReferralBody, user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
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
        return detail(reload_case(case_id), store.queue_status("reporting", case_id))

    @app.get("/api/access")
    def access(agent: str, user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        if agent not in (user.get("agents") or []):
            raise HTTPException(status_code=403, detail="not permitted")
        try:
            result: dict[str, Any] = agents.access(agent)
            return result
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


def _status_after(resp: dict[str, Any], action: dict[str, Any] | None) -> tuple[str, int]:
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


def _dynamo_store(settings: Settings) -> Store:
    import boto3
    from botocore.config import Config

    from .store import DynamoTable

    cfg = Config(region_name=settings.region, retries={"max_attempts": 4, "mode": "standard"},
                 connect_timeout=5, read_timeout=10)
    return Store(DynamoTable(boto3.resource("dynamodb", config=cfg).Table(settings.workspace_table)))


def build() -> FastAPI:
    settings = Settings()
    return create_app(settings, _dynamo_store(settings), AgentClient(settings))


def build_cases() -> FastAPI:
    settings = Settings()
    return create_case_app(settings, _dynamo_store(settings))


def reset_job() -> None:
    """Recreate the starting cases, and the demo account when the demo is on."""
    from .seeding import ensure_demo_account, reset_cases

    settings = Settings()
    store = _dynamo_store(settings)
    if settings.demo_enabled:
        ensure_demo_account(store)
    n = reset_cases(store)
    log.info('{"event":"cases_reset","cases":%d,"demo":%s}', n, str(settings.demo_enabled).lower())
