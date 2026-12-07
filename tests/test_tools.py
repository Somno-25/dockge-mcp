"""End-to-end MCP tool tests via FastMCP server instance."""

from __future__ import annotations

import json

import pytest

from dockge_mcp.config import Settings
from dockge_mcp.server import build_mcp_server


def _parse_tool_result(result) -> dict:
    # FastMCP call_tool returns (content_blocks, structured_data) or list of TextContent
    if isinstance(result, tuple) and len(result) == 2 and isinstance(result[1], dict):
        return result[1]
    blocks = result[0] if isinstance(result, tuple) else result
    return json.loads(blocks[0].text)


async def test_mcp_lists_expected_tools(test_settings: Settings, fake_docker) -> None:
    mcp = build_mcp_server(test_settings, docker_service=fake_docker)
    tools = await mcp.list_tools()
    tool_names = {t.name for t in tools}
    expected = {
        "list_stacks",
        "get_stack",
        "read_stack_env",
        "save_stack_env",
        "save_stack",
        "stack_action",
        "list_containers",
        "inspect_container",
        "container_logs",
        "container_action",
        "system_df",
        "prune_dangling_images",
    }
    assert expected.issubset(tool_names)


async def test_container_action_and_prune_confirmation(
    test_settings: Settings, fake_docker
) -> None:
    mcp = build_mcp_server(test_settings, docker_service=fake_docker)

    # Stopping a normal container requires confirmation
    res_stop_preview = _parse_tool_result(
        await mcp.call_tool("container_action", {"container": "nginx-web-1", "action": "stop"})
    )
    assert res_stop_preview["status"] == "confirmation_required"
    assert fake_docker.actions == []

    res_stop_done = _parse_tool_result(
        await mcp.call_tool(
            "container_action",
            {"container": "nginx-web-1", "action": "stop", "confirm": True},
        )
    )
    assert res_stop_done["status"] == "exited"
    assert fake_docker.actions == [("nginx-web-1", "stop")]

    # Stopping a protected stack container is rejected
    with pytest.raises(Exception, match="protected stack"):
        await mcp.call_tool(
            "container_action",
            {"container": "dockge", "action": "stop", "confirm": True},
        )

    # Prune requires confirmation
    prune_preview = _parse_tool_result(await mcp.call_tool("prune_dangling_images", {}))
    assert prune_preview["status"] == "confirmation_required"
    assert fake_docker.pruned is False

    prune_done = _parse_tool_result(await mcp.call_tool("prune_dangling_images", {"confirm": True}))
    assert prune_done["status"] == "pruned"
    assert fake_docker.pruned is True
