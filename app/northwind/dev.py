"""Run the whole app in one process for local testing.

Uses the synthetic data in memory, a memory workspace store, and real
Bedrock with your local AWS credentials. The support agent's archive is
marked denied in memory to mirror its IAM role.

    AWS_PROFILE=demo-admin python -m northwind.dev
"""
from __future__ import annotations

import logging
import os
from datetime import date, datetime, timezone
from typing import TYPE_CHECKING, Any

from .agents import runtime
from .agents.server import BASELINE
from .agents.tools import TOOL_NAMES, AgentContext
from .datasets import ARCHIVE, ORDERS, MemoryDataset
from .settings import Settings
from .synthetic import STAFF, build_dataset, seed_cases
from .workspace import auth
from .workspace.seeding import ensure_demo_account
from .workspace.server import create_app
from .workspace.store import MemoryTable, Store

if TYPE_CHECKING:
    from fastapi import FastAPI
    from mypy_boto3_bedrock_runtime import BedrockRuntimeClient


class InProcessAgents:
    def __init__(self, settings: Settings, bedrock: BedrockRuntimeClient):
        orders, archive = build_dataset()
        self.datasets = {
            "support": {ORDERS: MemoryDataset(ORDERS, orders), ARCHIVE: MemoryDataset(ARCHIVE, archive, denied=True)},
            "reporting": {ORDERS: MemoryDataset(ORDERS, orders), ARCHIVE: MemoryDataset(ARCHIVE, archive)},
        }
        self.settings, self.bedrock = settings, bedrock

    def respond(self, agent: str, payload: dict[str, Any]) -> dict[str, Any]:
        ctx = AgentContext(kind=agent, datasets=self.datasets[agent], business_date=date(2026, 12, 1),
                           case=payload["case"])
        return runtime.run(agent, ctx, payload["history"], self.bedrock, self.settings.model_id)

    def access(self, agent: str) -> dict[str, Any]:
        return {"agent": agent, "tool": TOOL_NAMES[agent][0], "tools": TOOL_NAMES[agent],
                "workload": f"{agent}-agent (local)", "service_account": f"{agent}-agent",
                "iam_role": f"northwind-{agent}-agent", "model": self.settings.model_id, "drift": [],
                "datasets": [{"name": n, "expected": e, "observed": self.datasets[agent][n].probe()}
                             for n, e in BASELINE[agent].items()],
                "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}


def build() -> FastAPI:
    import boto3

    settings = Settings(cookie_secure=False, demo_enabled=True)
    store = Store(MemoryTable())
    ensure_demo_account(store)
    password = os.environ.get("NW_DEV_PASSWORD", "northwind-dev")
    for s in STAFF:
        store.put_user({**s, "password_hash": auth.hash_password(password)})
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    owners = {"support": "A. Tremblay", "reporting": "M. Okafor"}
    for i, case in enumerate(seed_cases()):
        meta = {k: v for k, v in case.items() if k != "question"}
        meta.update(created_at=now, order=i)
        store.put_case(meta)
        store.add_turn(case["id"], 1, "user", owners[case["agent"]], text=case["question"])
    bedrock = boto3.client("bedrock-runtime", region_name=settings.region)
    return create_app(settings, store, InProcessAgents(settings, bedrock))


if __name__ == "__main__":
    import uvicorn

    logging.basicConfig(level="INFO")
    uvicorn.run(build(), host="127.0.0.1", port=int(os.environ.get("PORT", "8080")))
