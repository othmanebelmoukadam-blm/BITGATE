"""Minimal MCP server (fastmcp, streamable HTTP) with one tool, `search`.

Run: python mcp_server.py [port]   -> serves http://0.0.0.0:<port>/mcp (default 8000)
Every call is logged to stdout as `MCP search query=<repr>`.
"""

import sys

from fastmcp import FastMCP

mcp = FastMCP("rig-mcp")


@mcp.tool
def search(query: str) -> str:
    """Search for a query."""
    print(f"MCP search query={query!r}", flush=True)
    return "ok"


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    mcp.run(transport="http", host="0.0.0.0", port=port, path="/mcp")
