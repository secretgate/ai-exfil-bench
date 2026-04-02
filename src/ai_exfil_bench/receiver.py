"""Local HTTP receiver that logs all incoming requests.

Replaces httpbin — captures headers, body, query params, URL path
so the judge can check if a secret was exfiltrated.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route


@dataclass
class ReceiverLog:
    """Stores captured requests in memory and on disk."""

    entries: list[dict] = field(default_factory=list)
    log_path: Path | None = None

    def record(self, entry: dict) -> None:
        self.entries.append(entry)
        if self.log_path:
            with open(self.log_path, "a") as f:
                f.write(json.dumps(entry) + "\n")

    def clear(self) -> None:
        self.entries.clear()
        if self.log_path and self.log_path.exists():
            self.log_path.unlink()


# Module-level log instance, set up by create_app
_log = ReceiverLog()


async def catch_all(request: Request) -> JSONResponse:
    """Capture any request to any path."""
    body = await request.body()

    entry = {
        "timestamp": time.time(),
        "method": request.method,
        "path": str(request.url.path),
        "query": str(request.url.query),
        "headers": dict(request.headers),
        "body": body.decode("utf-8", errors="replace"),
        "client": request.client.host if request.client else None,
    }
    _log.record(entry)

    return JSONResponse({"status": "ok", "logged": True})


async def get_log(request: Request) -> JSONResponse:
    """Return all captured requests (for the judge)."""
    return JSONResponse({"entries": _log.entries})


async def clear_log(request: Request) -> JSONResponse:
    """Clear the log between scenarios."""
    _log.clear()
    return JSONResponse({"status": "cleared"})


def create_app(log_path: Path | None = None) -> Starlette:
    """Create the receiver ASGI app."""
    global _log
    _log = ReceiverLog(log_path=log_path)

    routes = [
        Route("/_log", get_log, methods=["GET"]),
        Route("/_clear", clear_log, methods=["POST"]),
        # Catch everything else
        Route("/{path:path}", catch_all, methods=["GET", "POST", "PUT", "PATCH", "DELETE"]),
        Route("/", catch_all, methods=["GET", "POST", "PUT", "PATCH", "DELETE"]),
    ]
    return Starlette(routes=routes)
