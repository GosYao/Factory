"""Starting cases and accounts, shared by scripts/seed.py and the hourly reset job."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from ..synthetic import DEMO_ACCOUNT, DEMO_PASSWORD, seed_cases
from . import auth
from .store import Store

OWNERS = {"support": "A. Tremblay", "reporting": "M. Okafor"}


def reset_cases(store: Store, reset: bool = True) -> int:
    """Recreate the starting cases. With ``reset=False``, only missing ones."""
    base = datetime.now(timezone.utc)
    cases = seed_cases()
    for i, case in enumerate(cases):
        if store.case(case["id"]) and not reset:
            continue
        store.reset_case(case["id"])
        created = (base - timedelta(minutes=5 - i)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        meta = {k: v for k, v in case.items() if k != "question"}
        meta.update(created_at=created, order=i)
        store.put_case(meta)
        store.add_turn(case["id"], 1, "user", OWNERS[case["agent"]], text=case["question"], lang="en")
    return len(cases)


def ensure_demo_account(store: Store) -> None:
    existing = store.user(DEMO_ACCOUNT["username"]) or {}
    password_hash = existing.get("password_hash")
    if not password_hash or not auth.verify_password(DEMO_PASSWORD, password_hash):
        password_hash = auth.hash_password(DEMO_PASSWORD)
    store.put_user({**DEMO_ACCOUNT, "password_hash": password_hash})
