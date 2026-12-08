"""Per-request DynamoDB call log with N+1 detection.

DynamoDB has no ORM to warn about N+1 access, so every table read and write
the app makes goes through a traced wrapper that records it in the log of the
request in progress. A request that reads the same key shape over and over
(one ``get`` per row of an earlier ``query``, say) is reported as an N+1:

    with querylog.capture() as calls:
        store.queue("support")
    calls.n_plus_one()          # [] when the access pattern is constant

The HTTP services log a warning for each N+1 a request makes; tests can call
``assert_no_n_plus_one`` to fail on one. Only key shapes are recorded, never
attribute values, so the log is safe to emit.
"""
from __future__ import annotations

import json
import logging
import re
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any

log = logging.getLogger("northwind.querylog")

DEFAULT_THRESHOLD = 5
READS = frozenset({"get", "query"})
_ID_PART = re.compile(r"#[^#]+")


@dataclass(frozen=True)
class Call:
    table: str
    op: str
    pk: str
    sk: str | None = None

    @property
    def shape(self) -> tuple[str, str, str, str | None]:
        """The call with ids masked: ``CASE#etransfer`` and ``CASE#card`` share ``CASE#*``."""
        return self.table, self.op, mask(self.pk), mask(self.sk) if self.sk is not None else None


@dataclass(frozen=True)
class Finding:
    table: str
    op: str
    pattern: str
    count: int

    def describe(self) -> str:
        return f"{self.count} {self.op} calls on {self.table} for {self.pattern}"


@dataclass
class QueryLog:
    calls: list[Call] = field(default_factory=list)

    def count(self, op: str | None = None, table: str | None = None) -> int:
        return sum(1 for c in self.calls if (op is None or c.op == op) and (table is None or c.table == table))

    def n_plus_one(self, threshold: int = DEFAULT_THRESHOLD) -> list[Finding]:
        """Read shapes repeated ``threshold`` or more times in this log."""
        shapes = Counter(c.shape for c in self.calls if c.op in READS)
        return [Finding(table, op, pk if sk is None else f"{pk} / {sk}", n)
                for (table, op, pk, sk), n in sorted(shapes.items(), key=lambda kv: (-kv[1], kv[0][:3]))
                if n >= threshold]


class NPlusOneError(AssertionError):
    pass


_current: ContextVar[QueryLog | None] = ContextVar("northwind_querylog", default=None)


def mask(key: str) -> str:
    return _ID_PART.sub("#*", key)


def record(table: str, op: str, pk: str, sk: str | None = None) -> None:
    current = _current.get()
    if current is not None:
        current.calls.append(Call(table, op, pk, sk))


@contextmanager
def capture() -> Iterator[QueryLog]:
    """Collect every traced call made in this context, including nested ones."""
    calls = QueryLog()
    token = _current.set(calls)
    try:
        yield calls
    finally:
        _current.reset(token)
        parent = _current.get()
        if parent is not None:
            parent.calls.extend(calls.calls)


def assert_no_n_plus_one(calls: QueryLog, threshold: int = DEFAULT_THRESHOLD) -> None:
    findings = calls.n_plus_one(threshold)
    if findings:
        raise NPlusOneError("N+1 access: " + "; ".join(f.describe() for f in findings))


def report(calls: QueryLog, route: str, threshold: int = DEFAULT_THRESHOLD) -> list[Finding]:
    findings = calls.n_plus_one(threshold) if threshold > 0 else []
    for f in findings:
        log.warning(json.dumps({"event": "n_plus_one", "route": route, "table": f.table, "op": f.op,
                                "pattern": f.pattern, "count": f.count}))
    if log.isEnabledFor(logging.DEBUG):
        log.debug(json.dumps({"event": "queries", "route": route, "total": len(calls.calls),
                              "reads": sum(1 for c in calls.calls if c.op in READS)}))
    return findings


def install(app: Any, threshold: int = DEFAULT_THRESHOLD) -> None:
    """Log the N+1 findings of every request ``app`` serves. ``threshold`` 0 turns it off."""

    @app.middleware("http")
    async def query_log(request, call_next):
        with capture() as calls:
            response = await call_next(request)
        route = request.scope.get("route")
        report(calls, getattr(route, "path", request.url.path), threshold)
        return response


class TracedTable:
    """A workspace table (``DynamoTable`` or ``MemoryTable``) that records each call."""

    def __init__(self, table: Any, name: str = "workspace"):
        self.table, self.name = table, name

    def get(self, pk, sk, consistent=False):
        record(self.name, "get", pk, sk)
        return self.table.get(pk, sk, consistent=consistent)

    def put(self, item, if_absent=False):
        record(self.name, "put", item["pk"], item["sk"])
        return self.table.put(item, if_absent=if_absent)

    def query(self, pk, prefix=None):
        record(self.name, "query", pk, prefix)
        return self.table.query(pk, prefix)

    def update_if(self, pk, sk, attr, expected, values):
        record(self.name, "update", pk, sk)
        return self.table.update_if(pk, sk, attr, expected, values)

    def delete(self, pk, sk):
        record(self.name, "delete", pk, sk)
        return self.table.delete(pk, sk)

    def increment_below(self, pk, sk, limit, ttl):
        record(self.name, "update", pk, sk)
        return self.table.increment_below(pk, sk, limit, ttl)


class TracedDataset:
    """A customer dataset that records each read. Exposes the wrapped dataset's attributes."""

    def __init__(self, dataset: Any):
        self.dataset = dataset

    def __getattr__(self, name):
        return getattr(self.dataset, name)

    def get(self, item_id):
        record(self.dataset.name, "get", "id#" + str(item_id))
        return self.dataset.get(item_id)

    def query(self, index, value, start=None, end=None):
        # Keep the value's kind ("etransfer#2026-11" -> "etransfer#*"), never a bare customer id.
        record(self.dataset.name, "query", index, mask(value) if "#" in str(value) else "*")
        return self.dataset.query(index, value, start, end)

    def probe(self):
        record(self.dataset.name, "get", "probe")
        return self.dataset.probe()
