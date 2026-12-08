"""Runtime configuration, read once from the environment."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import date, datetime
from zoneinfo import ZoneInfo

TORONTO = ZoneInfo("America/Toronto")


def _flag(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _business_date() -> date:
    raw = os.environ.get("NW_BUSINESS_DATE", "").strip()
    if raw:
        return date.fromisoformat(raw)
    return datetime.now(TORONTO).date()


@dataclass(frozen=True)
class Settings:
    region: str = field(default_factory=lambda: os.environ.get("AWS_REGION", "ca-central-1"))
    orders_table: str = field(default_factory=lambda: os.environ.get("NW_TABLE_ORDERS", "northwind-customer-orders"))
    archive_table: str = field(default_factory=lambda: os.environ.get("NW_TABLE_ARCHIVE", "northwind-customer-archive"))
    workspace_table: str = field(default_factory=lambda: os.environ.get("NW_TABLE_WORKSPACE", "northwind-workspace"))
    model_id: str = field(default_factory=lambda: os.environ.get("NW_MODEL_ID", "ca.anthropic.claude-sonnet-5-5"))
    business_date: date = field(default_factory=_business_date)
    agent_kind: str = field(default_factory=lambda: os.environ.get("NW_AGENT_KIND", "support"))
    agent_token: str = field(default_factory=lambda: os.environ.get("NW_AGENT_TOKEN", ""))
    workspace_url: str = field(default_factory=lambda: os.environ.get("NW_WORKSPACE_URL", "http://workspace:8081"))
    support_agent_url: str = field(default_factory=lambda: os.environ.get("NW_SUPPORT_AGENT_URL", "http://support-agent:8080"))
    reporting_agent_url: str = field(default_factory=lambda: os.environ.get("NW_REPORTING_AGENT_URL", "http://reporting-agent:8080"))
    cookie_secure: bool = field(default_factory=lambda: _flag("NW_COOKIE_SECURE", True))
    session_hours: int = field(default_factory=lambda: int(os.environ.get("NW_SESSION_HOURS", "8")))
    expected_role: str = field(default_factory=lambda: os.environ.get("NW_EXPECTED_ROLE", ""))
    service_account: str = field(default_factory=lambda: os.environ.get("NW_SERVICE_ACCOUNT", ""))
    workload: str = field(default_factory=lambda: os.environ.get("NW_WORKLOAD", ""))
    namespace: str = field(default_factory=lambda: os.environ.get("NW_NAMESPACE", ""))
    agent_timeout_seconds: float = field(default_factory=lambda: float(os.environ.get("NW_AGENT_TIMEOUT", "110")))
    demo_enabled: bool = field(default_factory=lambda: _flag("NW_DEMO_ENABLED", False))
    demo_visitor_daily: int = field(default_factory=lambda: int(os.environ.get("NW_DEMO_VISITOR_DAILY", "15")))
    demo_site_daily: int = field(default_factory=lambda: int(os.environ.get("NW_DEMO_SITE_DAILY", "500")))
    # Repeats of one read shape in a request that are logged as N+1 access; 0 turns the check off.
    n_plus_one_threshold: int = field(default_factory=lambda: int(os.environ.get("NW_N_PLUS_ONE_THRESHOLD", "5")))
