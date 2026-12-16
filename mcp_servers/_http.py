"""Shared runner: serve an MCPServer over streamable HTTP with a /health route."""

from __future__ import annotations

import argparse

from mcp.server.mcpserver import MCPServer
from starlette.requests import Request
from starlette.responses import JSONResponse


def add_health(server: MCPServer) -> None:
    @server.custom_route("/health", methods=["GET"])
    async def health(_: Request) -> JSONResponse:
        return JSONResponse({"status": "ok", "server": server.name})


def serve(server: MCPServer, default_port: int) -> None:
    parser = argparse.ArgumentParser(description=f"Run {server.name} (streamable HTTP)")
    parser.add_argument("--host", default="127.0.0.1", help="use 0.0.0.0 inside containers")
    parser.add_argument("--port", type=int, default=default_port)
    args = parser.parse_args()
    add_health(server)
    print(f"{server.name} listening on http://{args.host}:{args.port}/mcp")
    # Stateless: no server-side session, so any replica can answer any request, a restart or the idle
    # timeout never strands a client, and clients use one short connection per call.
    server.run(
        transport="streamable-http", host=args.host, port=args.port, stateless_http=True, json_response=True
    )
