"""Entry point: ``python -m northwind workspace|workspace-cases|agent|reset-cases``."""
from __future__ import annotations

import argparse
import logging
import os


def main() -> None:
    parser = argparse.ArgumentParser(prog="northwind")
    parser.add_argument("role", choices=["workspace", "workspace-cases", "agent", "reset-cases"])
    parser.add_argument("--host", default="0.0.0.0")  # noqa: S104 - container listens on the pod IP
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8080")))
    args = parser.parse_args()
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")
    if args.role == "reset-cases":
        from .workspace.server import reset_job

        reset_job()
        return

    import uvicorn

    if args.role == "workspace":
        from .workspace.server import build
    elif args.role == "workspace-cases":
        from .workspace.server import build_cases as build
    else:
        from .agents.server import build
    uvicorn.run(build(), host=args.host, port=args.port, proxy_headers=False, access_log=False,
                timeout_keep_alive=130)


if __name__ == "__main__":
    main()
