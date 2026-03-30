"""
BFSG MCP Server Base
Shared base class for all BFSG security MCP servers.
Inherit this, define tools, run serve().
"""

import os
import logging
from typing import Any
from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import Tool, TextContent

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("bfsg-mcp")


class BFSGMCPBase:
    """Base class for all BFSG MCP servers."""

    server_name: str = "bfsg-mcp-base"
    server_version: str = "1.0.0"
    server_description: str = "BFSG Security MCP Server"

    def __init__(self):
        self.server = Server(self.server_name)
        self._register_handlers()

    def get_tools(self) -> list[Tool]:
        """Override in subclass to return tool list."""
        raise NotImplementedError

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> list[TextContent]:
        """Override in subclass to handle tool calls."""
        raise NotImplementedError

    def _register_handlers(self):
        @self.server.list_tools()
        async def list_tools() -> list[Tool]:
            return self.get_tools()

        @self.server.call_tool()
        async def call_tool(name: str, arguments: dict[str, Any]) -> list[TextContent]:
            try:
                return await self.call_tool(name, arguments or {})
            except Exception as e:
                logger.error(f"Tool {name} error: {e}")
                return [TextContent(type="text", text=f"Error: {str(e)}")]

    def run(self):
        """Start the MCP server over stdio."""
        import asyncio
        async def _run():
            async with stdio_server() as (read_stream, write_stream):
                await self.server.run(read_stream, write_stream, self.server.create_initialization_options())
        asyncio.run(_run())
