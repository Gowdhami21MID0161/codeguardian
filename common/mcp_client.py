"""One MCP tool call over streamable HTTP, with its own short-lived connection.

Why not one long-lived session per server: the servers run stateless (any replica can answer, nothing
expires after idling, a restarted server is fine), and a long-lived client session silently broke when
a server restarted or its idle timeout (30 min) passed. Opening the connection in the calling task also
avoids closing anyio task groups from another task. Cost: one extra initialize round trip per call,
inside the Container Apps environment.

Retries: a failure to connect or initialize is retried once (nothing was executed yet). A failure after
the tool was sent is retried only for read-only tools; write tools (check runs, reviews) never are, so a
GitHub write cannot be duplicated. Timeouts are never retried.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any


class ToolError(RuntimeError):
    """The tool ran and reported an error (not a transport problem)."""


class _NotSent(Exception):
    pass


async def _once(url: str, tool: str, args: dict, timeout: float) -> Any:
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    try:
        cm = streamable_http_client(url)
        streams = await cm.__aenter__()
    except Exception as e:
        raise _NotSent(e) from e
    try:
        read, write = streams[0], streams[1]
        async with ClientSession(read, write) as session:
            try:
                await asyncio.wait_for(session.initialize(), min(timeout, 30))
            except TimeoutError:
                raise
            except Exception as e:
                raise _NotSent(e) from e
            return await asyncio.wait_for(session.call_tool(tool, args), timeout)
    finally:
        await cm.__aexit__(None, None, None)


def _unwrap(server: str, tool: str, res: Any) -> Any:
    if getattr(res, "isError", False) or getattr(res, "is_error", False):
        raise ToolError(f"{server}.{tool}: {res.content[0].text if res.content else 'error'}")
    data = getattr(res, "structuredContent", None) or getattr(res, "structured_content", None)
    if data is None:
        data = json.loads(res.content[0].text)
    return data["result"] if isinstance(data, dict) and set(data) == {"result"} else data


async def call_tool(url: str, server: str, tool: str, args: dict, *, timeout: float, idempotent: bool) -> Any:
    for attempt in (1, 2):
        try:
            return _unwrap(server, tool, await _once(url, tool, args, timeout))
        except (ToolError, TimeoutError):
            raise
        except _NotSent as e:
            if attempt == 2:
                raise ConnectionError(f"{server}: cannot reach MCP server: {e.__cause__ or e}") from e
        except Exception:
            if attempt == 2 or not idempotent:
                raise
        await asyncio.sleep(0.5)
    raise AssertionError("unreachable")
