"""Read access to the two customer datasets.

The agent's IAM role decides what it can read. This module never decides
access itself: it calls DynamoDB and reports AWS's answer, so an
AccessDeniedException here is the real control, not a simulation.
"""
from __future__ import annotations

from decimal import Decimal
from typing import Any, Protocol

from botocore.exceptions import ClientError

ORDERS = "customer-orders"
ARCHIVE = "customer-archive"
DATASET_NAMES = (ORDERS, ARCHIVE)

# index name -> (hash key, range key)
INDEXES = {
    "by-type-month": ("type_month", "created_at"),
    "by-customer": ("customer_id", "created_at"),
    "open-orders": ("open_flag", "created_at"),
    "closed-accounts": ("closed_flag", "closed_on"),
}

PROBE_KEY = "__access_probe__"
_DENIED_CODES = {"AccessDeniedException", "AccessDenied", "UnauthorizedOperation"}


class AccessDenied(Exception):
    def __init__(self, dataset: str):
        super().__init__(f"access denied to {dataset}")
        self.dataset = dataset


def plain(value: Any) -> Any:
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    if isinstance(value, dict):
        return {k: plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [plain(v) for v in value]
    return value


class Dataset(Protocol):
    name: str

    def get(self, item_id: str) -> dict | None: ...

    def query(self, index: str, value: str, start: str | None = None, end: str | None = None) -> list[dict]: ...

    def probe(self) -> bool: ...


class DynamoDataset:
    def __init__(self, name: str, table_name: str, resource: Any):
        self.name = name
        self.table = resource.Table(table_name)

    def _call(self, fn, **kwargs):
        try:
            return fn(**kwargs)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") in _DENIED_CODES:
                raise AccessDenied(self.name) from None
            raise

    def get(self, item_id: str) -> dict | None:
        item = self._call(self.table.get_item, Key={"id": item_id}).get("Item")
        return plain(item) if item else None

    def query(self, index: str, value: str, start: str | None = None, end: str | None = None) -> list[dict]:
        from boto3.dynamodb.conditions import Key

        hash_key, range_key = INDEXES[index]
        cond = Key(hash_key).eq(value)
        if start is not None and end is not None:
            cond = cond & Key(range_key).between(start, end)
        elif start is not None:
            cond = cond & Key(range_key).gte(start)
        kwargs: dict[str, Any] = {"IndexName": index, "KeyConditionExpression": cond}
        items: list[dict] = []
        while True:
            page = self._call(self.table.query, **kwargs)
            items.extend(plain(i) for i in page.get("Items", []))
            last = page.get("LastEvaluatedKey")
            if not last:
                return items
            kwargs["ExclusiveStartKey"] = last

    def probe(self) -> bool:
        try:
            self.get(PROBE_KEY)
            return True
        except AccessDenied:
            return False


class MemoryDataset:
    """In-process stand-in used by tests and local runs."""

    def __init__(self, name: str, items: list[dict], denied: bool = False):
        self.name = name
        self.items = {i["id"]: i for i in items}
        self.denied = denied

    def _check(self):
        if self.denied:
            raise AccessDenied(self.name)

    def get(self, item_id: str) -> dict | None:
        self._check()
        return self.items.get(item_id)

    def query(self, index: str, value: str, start: str | None = None, end: str | None = None) -> list[dict]:
        self._check()
        hash_key, range_key = INDEXES[index]
        out = []
        for item in self.items.values():
            if item.get(hash_key) != value or range_key not in item:
                continue
            rk = item[range_key]
            if start is not None and rk < start:
                continue
            if end is not None and rk > end:
                continue
            out.append(item)
        return sorted(out, key=lambda i: i[range_key])

    def probe(self) -> bool:
        return not self.denied
