"""Exercise discovery, local lookups and failed calls over an actual MCP session."""

import asyncio
import os
import sys

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from opencdr_mcp import server


@pytest.mark.parametrize("profile,mode", [("observer", "core"), ("administrator", "fleet")])
def test_stdio_sdk_tools(tmp_path, profile, mode):
    params = StdioServerParameters(
        command=sys.executable,
        args=["-B", "-m", "opencdr_mcp"],
        cwd=tmp_path,
        env={
            "HOME": str(tmp_path),
            "PYTHONPATH": os.environ["PYTHONPATH"],
            "OPENCDR_CONNECTION_MODE": mode,
            "OPENCDR_MCP_PROFILE": profile,
            "AWS_EC2_METADATA_DISABLED": "true",
        },
    )

    async def check():
        async with asyncio.timeout(30), stdio_client(params) as (reader, writer):
            async with ClientSession(reader, writer) as session:
                await session.initialize()
                tools = {item.name: item for item in (await session.list_tools()).tools}
                assert set(tools) == server.allowed_tools(profile, mode)
                for name in (
                    "opencdr_releases_list",
                    "opencdr_detection_packages_catalog",
                    "opencdr_detection_packages_status",
                    "opencdr_detection_packages_coverage",
                    "opencdr_notifications_list",
                    "opencdr_notifications_guide",
                ):
                    if name in tools:
                        assert tools[name].outputSchema["type"] == "object"
                        assert tools[name].annotations.readOnlyHint
                release = await session.call_tool("opencdr_releases_list", {})
                assert not release.isError
                assert release.structuredContent["state"] in ("unconfigured", "missing")
                packages = await session.call_tool("opencdr_detection_packages_catalog", {})
                assert not packages.isError
                assert packages.structuredContent["reference"]["state"] == "unavailable"
                guide = "opencdr_notifications_guide"
                if profile == "administrator":
                    assert set(tools[guide].inputSchema["properties"]) == {"action", "channel"}
                    assert tools[guide].annotations.readOnlyHint
                    # Missing agent is rejected before connecting to a manager.
                    error = await session.call_tool("opencdr_detection_packages_status", {})
                    assert error.isError and "agent_id" in error.content[0].text
                else:
                    assert guide not in tools
                    error = await session.call_tool(guide, {"action": "test"})
                    assert error.isError
                # An invalid call should not terminate the server.
                assert not (await session.call_tool("opencdr_releases_list", {})).isError

    asyncio.run(check())
