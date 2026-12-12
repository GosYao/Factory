"""Workspace state: staff, sessions, cases, turns, actions, and the audit trail.

One DynamoDB table with ``pk``/``sk`` keys. Only the workspace service's IAM
role can write it; the agents have no access to it.
"""
from __future__ import annotations

import copy
import json
import secrets
import threading
from datetime import datetime, timezone
from decimal import Decimal
from typing import TYPE_CHECKING, Any

from ..datasets import plain

if TYPE_CHECKING:
    from boto3.dynamodb.conditions import ConditionBase
    from mypy_boto3_dynamodb.service_resource import Table


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class DynamoTable:
    def __init__(self, table: Table):
        self.table = table

    def get(self, pk: str, sk: str, consistent: bool = False) -> dict[str, Any] | None:
        kwargs: dict[str, Any] = {"Key": {"pk": pk, "sk": sk}}
        if consistent:
            kwargs["ConsistentRead"] = True
        item = self.table.get_item(**kwargs).get("Item")
        return plain(item) if item else None

    def put(self, item: dict[str, Any], if_absent: bool = False) -> bool:
        from botocore.exceptions import ClientError

        kwargs: dict[str, Any] = {"Item": _to_dynamo(item)}
        if if_absent:
            kwargs["ConditionExpression"] = "attribute_not_exists(pk)"
        try:
            self.table.put_item(**kwargs)
            return True
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ConditionalCheckFailedException":
                return False
            raise

    def query(self, pk: str, prefix: str | None = None) -> list[dict[str, Any]]:
        from boto3.dynamodb.conditions import Key

        cond: ConditionBase = Key("pk").eq(pk)
        if prefix:
            cond = cond & Key("sk").begins_with(prefix)
        kwargs: dict[str, Any] = {"KeyConditionExpression": cond}
        out: list[dict[str, Any]] = []
        while True:
            page = self.table.query(**kwargs)
            out.extend(plain(i) for i in page.get("Items", []))
            if not page.get("LastEvaluatedKey"):
                return out
            kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]

    def update_if(self, pk: str, sk: str, attr: str, expected: Any, values: dict[str, Any]) -> bool:
        from botocore.exceptions import ClientError

        names = {f"#k{i}": k for i, k in enumerate(values)}
        vals = {f":v{i}": _to_dynamo(v) for i, v in enumerate(values.values())}
        names["#cond"] = attr
        vals[":expected"] = expected
        expr = "SET " + ", ".join(f"#k{i} = :v{i}" for i in range(len(values)))
        try:
            self.table.update_item(Key={"pk": pk, "sk": sk}, UpdateExpression=expr,
                                   ConditionExpression="#cond = :expected",
                                   ExpressionAttributeNames=names, ExpressionAttributeValues=vals)
            return True
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ConditionalCheckFailedException":
                return False
            raise

    def delete(self, pk: str, sk: str) -> None:
        self.table.delete_item(Key={"pk": pk, "sk": sk})

    def increment_below(self, pk: str, sk: str, limit: int, ttl: int) -> bool:
        from botocore.exceptions import ClientError

        try:
            self.table.update_item(Key={"pk": pk, "sk": sk}, UpdateExpression="ADD #c :one SET #t = :ttl",
                                   ConditionExpression="attribute_not_exists(#c) OR #c < :limit",
                                   ExpressionAttributeNames={"#c": "count", "#t": "ttl"},
                                   ExpressionAttributeValues={":one": 1, ":limit": limit, ":ttl": ttl})
            return True
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ConditionalCheckFailedException":
                return False
            raise


class MemoryTable:
    def __init__(self) -> None:
        self.items: dict[tuple[str, str], dict[str, Any]] = {}
        self.lock = threading.Lock()

    def get(self, pk: str, sk: str, consistent: bool = False) -> dict[str, Any] | None:
        with self.lock:
            item = self.items.get((pk, sk))
            return copy.deepcopy(item) if item else None

    def put(self, item: dict[str, Any], if_absent: bool = False) -> bool:
        with self.lock:
            key = (item["pk"], item["sk"])
            if if_absent and key in self.items:
                return False
            self.items[key] = copy.deepcopy(item)
            return True

    def query(self, pk: str, prefix: str | None = None) -> list[dict[str, Any]]:
        with self.lock:
            rows = [copy.deepcopy(v) for (p, s), v in self.items.items()
                    if p == pk and (prefix is None or s.startswith(prefix))]
        return sorted(rows, key=lambda r: r["sk"])

    def update_if(self, pk: str, sk: str, attr: str, expected: Any, values: dict[str, Any]) -> bool:
        with self.lock:
            item = self.items.get((pk, sk))
            if not item or item.get(attr) != expected:
                return False
            item.update(copy.deepcopy(values))
            return True

    def delete(self, pk: str, sk: str) -> None:
        with self.lock:
            self.items.pop((pk, sk), None)

    def increment_below(self, pk: str, sk: str, limit: int, ttl: int) -> bool:
        with self.lock:
            item = self.items.setdefault((pk, sk), {"pk": pk, "sk": sk, "count": 0})
            if item["count"] >= limit:
                return False
            item.update(count=item["count"] + 1, ttl=ttl)
            return True


def _to_dynamo(value: Any) -> Any:
    if isinstance(value, float):
        return Decimal(str(value))
    if isinstance(value, dict):
        return {k: _to_dynamo(v) for k, v in value.items() if v is not None}
    if isinstance(value, list):
        return [_to_dynamo(v) for v in value]
    return value


class Store:
    def __init__(self, table: DynamoTable | MemoryTable):
        self.t = table

    def ping(self) -> None:
        self.t.get("HEALTH", "PING")

    # staff ---------------------------------------------------------------
    def user(self, username: str) -> dict[str, Any] | None:
        return self.t.get(f"USER#{username}", "PROFILE")

    def put_user(self, profile: dict[str, Any]) -> None:
        self.t.put({"pk": f"USER#{profile['username']}", "sk": "PROFILE", **profile})

    def record_failure(self, username: str, now: float, lock_after: int, lock_seconds: int) -> None:
        user = self.user(username)
        if not user:
            return
        failures = int(user.get("failed_logins", 0)) + 1
        user["failed_logins"] = failures
        if failures >= lock_after:
            user["locked_until"] = int(now + lock_seconds)
            user["failed_logins"] = 0
        self.t.put(user)

    def record_success(self, username: str) -> None:
        user = self.user(username)
        if user and (user.get("failed_logins") or user.get("locked_until")):
            user["failed_logins"] = 0
            user.pop("locked_until", None)
            self.t.put(user)

    def consume(self, key: str, limit: int, ttl: int) -> bool:
        """Count one use of ``key``; False once ``limit`` uses are reached."""
        return self.t.increment_below(f"QUOTA#{key}", "COUNT", limit, ttl)

    # sessions ------------------------------------------------------------
    def create_session(self, token_hash: str, username: str, expires: int) -> None:
        self.t.put({"pk": f"SESSION#{token_hash}", "sk": "SESSION", "username": username,
                    "expires": expires, "ttl": expires, "created_at": now_iso()})

    def session(self, token_hash: str) -> dict[str, Any] | None:
        return self.t.get(f"SESSION#{token_hash}", "SESSION")

    def delete_session(self, token_hash: str) -> None:
        self.t.delete(f"SESSION#{token_hash}", "SESSION")

    # cases ---------------------------------------------------------------
    def put_case(self, meta: dict[str, Any], status: str = "new") -> None:
        case_id, agent = meta["id"], meta["agent"]
        self.t.put({"pk": f"CASE#{case_id}", "sk": "META", **meta})
        self.t.put({"pk": f"QUEUE#{agent}", "sk": f"CASE#{meta.get('order', 0):03d}#{case_id}", "case_id": case_id,
                    "status": status, "status_count": 0, "updated_at": now_iso()})

    def reset_case(self, case_id: str) -> None:
        for row in self.t.query(f"CASE#{case_id}"):
            self.t.delete(row["pk"], row["sk"])

    def queue(self, agent: str) -> list[dict[str, Any]]:
        entries = self.t.query(f"QUEUE#{agent}")
        out: list[dict[str, Any]] = []
        for e in entries:
            meta = self.t.get(f"CASE#{e['case_id']}", "META")
            if meta:
                out.append({"entry": e, "meta": meta})
        return out

    def set_status(self, agent: str, case_id: str, status: str, count: int = 0) -> None:
        for e in self.t.query(f"QUEUE#{agent}"):
            if e["case_id"] == case_id:
                e.update(status=status, status_count=count, updated_at=now_iso())
                self.t.put(e)

    def queue_status(self, agent: str, case_id: str) -> dict[str, Any] | None:
        for e in self.t.query(f"QUEUE#{agent}"):
            if e["case_id"] == case_id:
                return e
        return None

    def case_meta(self, case_id: str) -> dict[str, Any] | None:
        """Resolve current scope without loading turns, actions, or staff data."""
        return self.t.get(f"CASE#{case_id}", "META", consistent=True)

    def case(self, case_id: str) -> dict[str, Any] | None:
        rows = self.t.query(f"CASE#{case_id}")
        meta = next((r for r in rows if r["sk"] == "META"), None)
        if not meta:
            return None
        turns: list[dict[str, Any]] = []
        for r in rows:
            if r["sk"].startswith("TURN#"):
                if "payload" in r:
                    r["response"] = json.loads(r.pop("payload"))
                turns.append(r)
        actions = [r for r in rows if r["sk"].startswith("ACTION#")]
        return {
            "meta": meta,
            "turns": turns,
            "audit": [r for r in rows if r["sk"].startswith("AUDIT#")],
            "action": actions[-1] if actions else None,
            "summary": next((r for r in rows if r["sk"] == "SUMMARY"), None),
            "referrals": {int(r["index"]): r for r in rows if r["sk"].startswith("REFERRAL#")},
        }

    def add_turn(self, case_id: str, number: int, role: str, actor: str, *, text: dict[str, Any] | None = None,
                 response: dict[str, Any] | None = None, lang: str | None = None) -> bool:
        item: dict[str, Any] = {"pk": f"CASE#{case_id}", "sk": f"TURN#{number:04d}", "n": number, "role": role,
                                "actor": actor, "created_at": now_iso()}
        if text is not None:
            item["text"] = text
        if lang:
            item["lang"] = lang
        if response is not None:
            item["payload"] = json.dumps(response, ensure_ascii=False)
        return self.t.put(item, if_absent=True)

    def add_audit(self, case_id: str, actor: str, text: dict[str, Any], at: str | None = None, kind: str = "event") -> None:
        at = at or now_iso()
        self.t.put({"pk": f"CASE#{case_id}", "sk": f"AUDIT#{at}#{secrets.token_hex(3)}", "at": at, "actor": actor,
                    "text": text, "kind": kind})

    def propose(self, case_id: str, turn: int, action: dict[str, Any]) -> None:
        self.t.put({"pk": f"CASE#{case_id}", "sk": f"ACTION#{turn:04d}", "turn": turn, "status": "proposed",
                    "proposed_at": now_iso(), **action})

    def decide(self, case_id: str, action_sk: str, status: str, by: str, at: str) -> bool:
        return self.t.update_if(f"CASE#{case_id}", action_sk, "status", "proposed",
                                {"status": status, "decided_by": by, "decided_at": at})

    def add_team_item(self, team_code: str, case_id: str, payload: dict[str, Any]) -> None:
        at = now_iso()
        self.t.put({"pk": f"TEAM#{team_code}", "sk": f"{at}#{case_id}", "case_id": case_id, "created_at": at,
                    "status": "open", **payload})

    def team_items(self, team_code: str) -> list[dict[str, Any]]:
        return self.t.query(f"TEAM#{team_code}")

    def add_summary(self, case_id: str, by: str, at: str, payload: dict[str, Any]) -> bool:
        ok = self.t.put({"pk": f"CASE#{case_id}", "sk": "SUMMARY", "by": by, "at": at}, if_absent=True)
        if ok:
            self.t.put({"pk": f"REPORT#daily-summary#{at[:10]}", "sk": f"{at}#{case_id}", "case_id": case_id,
                        "added_by": by, **payload})
        return ok

    def refer(self, case_id: str, index: int, ref: str, by: str, at: str) -> bool:
        return self.t.put({"pk": f"CASE#{case_id}", "sk": f"REFERRAL#{index:02d}", "index": index, "ref": ref,
                           "by": by, "at": at}, if_absent=True)
