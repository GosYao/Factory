"""Load synthetic data and starting cases into the NorthWind tables.

Run with operator credentials (not an application role):

    AWS_PROFILE=demo-admin python scripts/seed.py --data --workspace

Staff passwords are generated on first run and stored only in AWS Secrets
Manager (``northwind/staff-initial-credentials``). This script never prints
them. Re-running keeps existing passwords unless ``--rotate-passwords``.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))

import boto3  # noqa: E402
from botocore.exceptions import ClientError  # noqa: E402

from northwind.datasets import _DENIED_CODES  # noqa: E402,F401
from northwind.synthetic import STAFF, build_dataset  # noqa: E402
from northwind.workspace.auth import generate_password, hash_password  # noqa: E402
from northwind.workspace.seeding import ensure_demo_account, reset_cases  # noqa: E402
from northwind.workspace.store import DynamoTable, Store  # noqa: E402

if TYPE_CHECKING:
    from mypy_boto3_dynamodb.service_resource import Table
    from mypy_boto3_secretsmanager import SecretsManagerClient

SECRET = "{prefix}/staff-initial-credentials"
_float_free: Callable[[dict[str, Any]], dict[str, Any]] = lambda item: json.loads(json.dumps(item))  # noqa: E731


def write_items(table: Table, items: list[dict[str, Any]]) -> None:
    with table.batch_writer(overwrite_by_pkeys=["id"]) as batch:
        for item in items:
            batch.put_item(Item=_float_free(item))


def passwords(sm: SecretsManagerClient, rotate: bool, secret: str) -> dict[str, str]:
    current: dict[str, str] = {}
    exists = True
    try:
        current = json.loads(sm.get_secret_value(SecretId=secret)["SecretString"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        exists = False
    changed = False
    for s in STAFF:
        if rotate or s["username"] not in current:
            current[s["username"]] = generate_password()
            changed = True
    if changed:
        body = json.dumps(current)
        if exists:
            sm.put_secret_value(SecretId=secret, SecretString=body)
        else:
            sm.create_secret(Name=secret, SecretString=body, Tags=[{"Key": "app", "Value": "northwind"}],
                             Description="Initial passwords for synthetic NorthWind staff accounts")
    return current


def seed_workspace(store: Store, sm: SecretsManagerClient, rotate: bool, reset: bool, secret: str, demo: bool = True) -> None:
    pw = passwords(sm, rotate, secret)
    for s in STAFF:
        existing = store.user(s["username"]) or {}
        profile = {**s, "password_hash": existing.get("password_hash")}
        if rotate or not profile["password_hash"]:
            profile["password_hash"] = hash_password(pw[s["username"]])
        store.put_user(profile)
    if demo:
        ensure_demo_account(store)
    n = reset_cases(store, reset)
    print(f"workspace: {len(STAFF)} staff accounts{' + demo account' if demo else ''}, {n} cases (reset={reset})")


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--region", default="ca-central-1")
    p.add_argument("--prefix", default="northwind")
    p.add_argument("--data", action="store_true", help="load customer-orders and customer-archive")
    p.add_argument("--workspace", action="store_true", help="load staff accounts and starting cases")
    p.add_argument("--reset-cases", action="store_true", help="clear and recreate the starting cases")
    p.add_argument("--rotate-passwords", action="store_true")
    p.add_argument("--no-demo", action="store_true", help="do not create the public demo account (staging)")
    a = p.parse_args()
    ddb = boto3.resource("dynamodb", region_name=a.region)
    if a.data:
        orders, archive = build_dataset()
        write_items(ddb.Table(f"{a.prefix}-customer-orders"), orders)
        write_items(ddb.Table(f"{a.prefix}-customer-archive"), archive)
        print(f"data: {len(orders)} active orders, {len(archive)} archive records")
    if a.workspace:
        store = Store(DynamoTable(ddb.Table(f"{a.prefix}-workspace")))
        seed_workspace(store, boto3.client("secretsmanager", region_name=a.region), a.rotate_passwords,
                       a.reset_cases, SECRET.format(prefix=a.prefix), demo=not a.no_demo)


if __name__ == "__main__":
    main()
