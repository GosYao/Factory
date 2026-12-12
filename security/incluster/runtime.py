"""Runtime reachability: which OS and Python packages the app actually loads.

Starts the real app (``python -m northwind`` builds the same objects) from the
deployed image inside a staging pod, serves it with uvicorn on 127.0.0.1, sends
it the requests its clients send, then records every file mapped into the
process (/proc/self/maps) and every imported module. Mapped files are matched
to Debian packages through /var/lib/dpkg/info/*.list; modules to Python
distributions through importlib.metadata.

The probe pod's identity can read no table and call no model, so data and
Bedrock calls fail with AccessDenied after the TLS connection is made: the
same botocore, urllib3 and OpenSSL code runs either way.

The dpkg and Python package lists are recorded too, so the result can be
matched to the image Trivy scanned.

    python runtime.py workspace|support|reporting /results/runtime-<role>.json
"""
from __future__ import annotations

import glob
import importlib.metadata
import json
import os
import socket
import sys
import threading
import time
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    import uvicorn
    from fastapi import FastAPI


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port: int = s.getsockname()[1]
        return port


def serve(app: FastAPI, port: int) -> uvicorn.Server:
    import uvicorn

    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning",
                                           proxy_headers=False, access_log=False))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(100):
        if server.started:
            return server
        time.sleep(0.1)
    raise RuntimeError("uvicorn did not start")


def exercise(role: str, port: int) -> list[dict[str, int | str]]:
    import httpx

    base = f"http://127.0.0.1:{port}"
    calls: list[dict[str, int | str]] = []
    requests: list[tuple[str, str, dict[str, Any] | None]]
    if role == "workspace":
        requests = [("GET", "/healthz", None), ("GET", "/readyz", None), ("GET", "/", None),
                    ("GET", "/static/app.js", None), ("GET", "/api/config", None),
                    ("POST", "/api/login", {"username": "probe", "password": "not-a-password"}),
                    ("GET", "/api/cases?agent=support", None)]
    else:
        requests = [("GET", "/healthz", None), ("GET", "/v1/access", None),
                    ("POST", "/v1/respond", {"case": {}, "history": [{"role": "user", "text": "status?"}]})]
    with httpx.Client(base_url=base, timeout=30, headers={"X-NW-CSRF": "1"}) as client:
        for method, path, body in requests:
            status: int | str
            try:
                status = client.request(method, path, json=body).status_code
            except httpx.HTTPError as error:
                status = type(error).__name__
            calls.append({"request": f"{method} {path}", "status": status})
    if role != "workspace":
        # The token check rejects the request before any AWS call; make one directly so the
        # DynamoDB, STS and Bedrock client code paths are loaded the way a real request loads them.
        from northwind.settings import Settings
        import boto3
        from botocore.exceptions import BotoCoreError, ClientError

        settings = Settings()
        for name, fn in (("dynamodb", lambda: boto3.resource("dynamodb", region_name=settings.region)
                          .Table(settings.orders_table).get_item(Key={"id": "probe"})),
                         ("sts", lambda: boto3.client("sts", region_name=settings.region).get_caller_identity()),
                         ("bedrock-runtime", lambda: boto3.client("bedrock-runtime", region_name=settings.region)
                          .converse(modelId=settings.model_id, messages=[{"role": "user", "content": [{"text": "x"}]}]))):
            try:
                fn()
                calls.append({"request": f"aws {name}", "status": "ok"})
            except (ClientError, BotoCoreError) as error:
                calls.append({"request": f"aws {name}", "status": type(error).__name__})
    return calls


def dpkg_owner_map() -> tuple[dict[str, str], dict[str, str]]:
    owners: dict[str, str] = {}
    for listing in glob.glob("/var/lib/dpkg/info/*.list"):
        package = os.path.basename(listing)[:-5].split(":")[0]
        with open(listing, errors="replace") as fh:
            for line in fh:
                path = line.strip()
                if path:
                    owners[path] = package
                    owners.setdefault(os.path.realpath(path), package)
    versions: dict[str, str] = {}
    name = None
    with open("/var/lib/dpkg/status", errors="replace") as fh:
        for line in fh:
            if line.startswith("Package: "):
                name = line.split(": ", 1)[1].strip()
            elif line.startswith("Version: ") and name:
                versions[name] = line.split(": ", 1)[1].strip()
    return owners, versions


def mapped_files() -> list[str]:
    files = set()
    with open("/proc/self/maps") as fh:
        for line in fh:
            parts = line.split(None, 5)
            if len(parts) == 6 and parts[5].strip().startswith("/"):
                files.add(parts[5].strip().replace(" (deleted)", ""))
    return sorted(files)


def owner_of(path: str, owners: dict[str, str]) -> str | None:
    real = os.path.realpath(path)
    for candidate in (path, real, real.replace("/usr/lib/", "/lib/", 1), real.replace("/lib/", "/usr/lib/", 1)):
        if candidate in owners:
            return owners[candidate]
    return None


def imported_dists() -> list[str]:
    top = {name.split(".")[0] for name, module in list(sys.modules.items()) if module is not None}
    mapping = importlib.metadata.packages_distributions()
    return sorted({d for name in top for d in mapping.get(name, [])})


def main(role: str, out: str) -> int:
    if role in ("support", "reporting"):
        os.environ["NW_AGENT_KIND"] = role
        from northwind.agents.server import build
    else:
        from northwind.workspace.server import build
    server = serve(build(), port := free_port())
    calls = exercise(role, port)
    server.should_exit = True
    owners, versions = dpkg_owner_map()
    files = mapped_files()
    loaded: dict[str, list[str]] = {}
    unowned: list[str] = []
    for path in files:
        package = owner_of(path, owners)
        if package:
            loaded.setdefault(package, []).append(path)
        else:
            unowned.append(path)
    doc = {"check": "runtime", "role": role, "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "pod": os.environ.get("POD_NAME", ""), "requests": calls,
           "loaded_os_packages": sorted(loaded), "loaded_files": loaded, "unowned_files": unowned,
           "imported_python_dists": imported_dists(),
           "dpkg_packages": versions,
           "python_dists": {d.metadata["Name"].lower(): d.version for d in importlib.metadata.distributions()}}
    with open(out, "w") as fh:
        json.dump(doc, fh, indent=1)
    print(f"runtime {role}: {len(loaded)} Debian packages mapped, {len(doc['imported_python_dists'])} Python "
          f"distributions imported, requests {[c['status'] for c in calls]}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
