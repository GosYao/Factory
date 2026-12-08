"""HTTP server for one agent (support or reporting).

Only the workspace service may call it: NetworkPolicy limits ingress to the
workspace pods, and every request must carry the shared bearer token.
"""
from __future__ import annotations

import hmac
import logging
import re
import threading
import time
from datetime import datetime, timezone
from typing import Any

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from .. import querylog
from ..datasets import ARCHIVE, DATASET_NAMES, ORDERS, Dataset
from ..settings import Settings
from . import runtime
from .tools import TOOL_NAMES, AgentContext

log = logging.getLogger("northwind.agent")

# The approved access baseline. The live probe is compared with it.
BASELINE = {
    "support": {ORDERS: True, ARCHIVE: False},
    "reporting": {ORDERS: True, ARCHIVE: True},
}


class Turn(BaseModel):
    role: str
    text: str = Field(max_length=4000)


class RespondRequest(BaseModel):
    case: dict
    history: list[Turn] = Field(max_length=40)


def create_app(settings: Settings, datasets: dict[str, Dataset], bedrock: Any, sts: Any,
               workspace: Any = None) -> FastAPI:
    kind = settings.agent_kind
    app = FastAPI(title=f"northwind-{kind}-agent", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.workspace = workspace
    querylog.install(app, settings.n_plus_one_threshold)
    datasets = {name: querylog.TracedDataset(ds) for name, ds in datasets.items()}
    cache: dict[str, Any] = {}
    lock = threading.Lock()

    def authorize(authorization: str = Header(default="")) -> None:
        expected = f"Bearer {settings.agent_token}"
        if not settings.agent_token or not hmac.compare_digest(authorization.encode(), expected.encode()):
            raise HTTPException(status_code=401, detail="unauthorized")

    @app.get("/healthz")
    def healthz() -> dict:
        return {"ok": True, "agent": kind}

    @app.get("/v1/access", dependencies=[Depends(authorize)])
    def access() -> dict:
        with lock:
            if cache.get("at", 0) > time.monotonic() - 30:
                return cache["value"]
        try:
            arn = sts.get_caller_identity()["Arn"]
        except Exception:  # noqa: BLE001 - report, do not crash the panel
            log.exception("identity lookup failed")
            arn = ""
        match = re.search(r":assumed-role/([^/]+)/", arn)
        role = match.group(1) if match else None
        rows, drift = [], []
        for name in DATASET_NAMES:
            try:
                observed: bool | None = datasets[name].probe()
            except Exception:  # noqa: BLE001
                log.exception("probe failed for %s", name)
                observed = None
            expected = BASELINE[kind][name]
            rows.append({"name": name, "expected": expected, "observed": observed})
            if observed is not None and observed != expected:
                drift.append(name)
        if settings.expected_role and role and role != settings.expected_role:
            drift.append("iam-role")
        value = {
            "agent": kind, "tool": TOOL_NAMES[kind][0], "tools": TOOL_NAMES[kind],
            "workload": settings.workload, "service_account": settings.service_account,
            "namespace": settings.namespace, "iam_role": role, "expected_role": settings.expected_role or None,
            "datasets": rows, "drift": drift, "model": settings.model_id,
            "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        with lock:
            cache.update(at=time.monotonic(), value=value)
        return value

    @app.post("/v1/respond", dependencies=[Depends(authorize)])
    def respond(req: RespondRequest) -> dict:
        case_id = req.case.get("id")
        if not isinstance(case_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", case_id):
            raise HTTPException(status_code=422, detail="a valid case id is required")
        # The token authenticates the caller, not its claimed customer scope.
        # Resolve only the id at the fixed workspace service, never a request URL.
        if app.state.workspace is None:
            raise HTTPException(status_code=503, detail="case lookup unavailable")
        try:
            response = app.state.workspace.get(f"/internal/v1/cases/{kind}/{case_id}",
                                               headers={"Authorization": f"Bearer {settings.agent_token}"})
            if response.status_code == 404:
                raise HTTPException(status_code=404, detail="case not found")
            if response.status_code != 200:
                raise HTTPException(status_code=503, detail="case lookup unavailable")
            case = response.json()
        except (httpx.HTTPError, ValueError):
            raise HTTPException(status_code=503, detail="case lookup unavailable") from None
        if not isinstance(case, dict) or case.get("id") != case_id:
            raise HTTPException(status_code=503, detail="case lookup unavailable")
        customer = case.get("customer")
        if kind == "support" and (not isinstance(customer, dict)
                                  or not isinstance(customer.get("customer_id"), str)
                                  or not customer["customer_id"].strip()):
            raise HTTPException(status_code=403, detail="case has no customer scope")
        ctx = AgentContext(kind=kind, datasets=datasets, business_date=settings.business_date, case=case)
        try:
            return runtime.run(kind, ctx, [t.model_dump() for t in req.history], bedrock, settings.model_id)
        except runtime.AgentError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
        except Exception:  # noqa: BLE001
            log.exception("agent run failed")
            raise HTTPException(status_code=502, detail="the agent could not complete this request") from None

    return app


def build() -> FastAPI:
    import boto3
    from botocore.config import Config

    from ..datasets import DynamoDataset

    settings = Settings()
    cfg = Config(region_name=settings.region, retries={"max_attempts": 4, "mode": "adaptive"},
                 connect_timeout=5, read_timeout=90)
    ddb = boto3.resource("dynamodb", config=cfg)
    datasets = {ORDERS: DynamoDataset(ORDERS, settings.orders_table, ddb),
                ARCHIVE: DynamoDataset(ARCHIVE, settings.archive_table, ddb)}
    sts = boto3.client("sts", config=cfg, endpoint_url=f"https://sts.{settings.region}.amazonaws.com")
    workspace = httpx.Client(base_url=settings.workspace_url, timeout=10, follow_redirects=False, trust_env=False)
    return create_app(settings, datasets, boto3.client("bedrock-runtime", config=cfg), sts, workspace)
