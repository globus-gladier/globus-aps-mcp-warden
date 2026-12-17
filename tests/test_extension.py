"""The extension on a plain MCP server that has nothing to do with Globus, plus a check that the
package only imports what it declares as dependencies."""

import ast
import sys
from pathlib import Path
from typing import Any

import pytest
from mcp.client import Client
from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

import globus_aps_mcp_warden
from globus_aps_mcp_warden import (
    AnnotationResolver,
    Warden,
    WardenConfig,
    WardenExtension,
)

PACKAGE = Path(globus_aps_mcp_warden.__file__).parent
ALLOWED_THIRD_PARTY = {"mcp", "pydantic", "yaml"}


def test_imports_only_stdlib_and_declared_dependencies():
    offenders = []
    for path in PACKAGE.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            roots = []
            if isinstance(node, ast.Import):
                roots = [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                roots = [node.module.split(".")[0]]
            offenders += [
                f"{path.name}: {r}"
                for r in roots
                if r
                not in sys.stdlib_module_names | ALLOWED_THIRD_PARTY | {"globus_aps_mcp_warden"}
            ]
    assert offenders == []


# -- a plain server, with nothing from this project ------------------------------------------


def plain_server(sink: Any = None, **config: Any) -> MCPServer:
    warden = Warden(WardenConfig.model_validate(config), sink=sink)
    resolver = AnnotationResolver()
    mcp = MCPServer("plain", extensions=[WardenExtension(warden, resolver)])
    resolver.bind(mcp)
    calls: list[str] = []
    mcp.calls = calls  # type: ignore[attr-defined]

    def tool(name: str, annotations: ToolAnnotations | None) -> None:
        def run() -> str:
            calls.append(name)
            return name

        mcp.add_tool(run, name=name, annotations=annotations)

    tool("peek", ToolAnnotations(read_only_hint=True))
    tool("edit", ToolAnnotations(read_only_hint=False, destructive_hint=False))
    tool("wipe", ToolAnnotations(destructive_hint=True))
    tool("mystery", None)
    return mcp


class Sink:
    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []

    def emit(self, event: dict[str, Any]) -> None:
        self.events.append(event)


@pytest.mark.anyio
async def test_max_access_is_enforced_from_annotations_with_unannotated_as_destructive():
    mcp = plain_server(max_access="write")
    async with Client(mcp) as c:
        outcomes = {
            n: (await c.call_tool(n, {})).is_error for n in ("peek", "edit", "wipe", "mystery")
        }
    assert outcomes == {"peek": False, "edit": False, "wipe": True, "mystery": True}
    assert mcp.calls == ["peek", "edit"]  # type: ignore[attr-defined]


@pytest.mark.anyio
async def test_tools_can_be_denied_by_name():
    mcp = plain_server(deny=[{"tools": ["edit"]}])
    async with Client(mcp) as c:
        denied = await c.call_tool("edit", {})
        allowed = await c.call_tool("peek", {})
    assert denied.is_error and "deny[0]" in denied.content[0].text
    assert not allowed.is_error


@pytest.mark.anyio
async def test_every_call_is_audited_and_unknown_tools_are_left_to_the_server():
    sink = Sink()
    mcp = plain_server(sink, audit={}, rate_limits=[{"tools": ["*"], "limit": 1, "per": 60}])
    async with Client(mcp) as c:
        await c.call_tool("peek", {})
        throttled = await c.call_tool("peek", {})
        unknown = await c.call_tool("nonexistent", {})
    assert throttled.is_error and "Rate limit" in throttled.content[0].text
    assert unknown.is_error and "nonexistent" in unknown.content[0].text.lower()
    outcomes = [(e["tool"], e["outcome"]) for e in sink.events]
    assert outcomes == [("peek", "allowed"), ("peek", "ok"), ("peek", "throttled")]


@pytest.mark.anyio
async def test_unbound_resolver_is_a_loud_failure_not_a_silent_pass():
    resolver = AnnotationResolver()
    with pytest.raises(RuntimeError, match="bind"):
        await resolver("peek", {})


@pytest.mark.anyio
async def test_allowlist_works_on_a_plain_server():
    mcp = plain_server(allow=[{"tools": ["peek"]}])
    async with Client(mcp) as c:
        allowed = await c.call_tool("peek", {})
        blocked = await c.call_tool("edit", {})
    assert not allowed.is_error
    assert blocked.is_error and "allow (not listed)" in blocked.content[0].text
    assert mcp.calls == ["peek"]  # type: ignore[attr-defined]


@pytest.mark.anyio
async def test_the_ids_of_what_a_call_created_are_audited_and_nothing_else_from_the_result():
    sink = Sink()
    mcp = plain_server(sink, audit={})

    def submit() -> dict[str, str]:
        return {"task_id": "t-1", "code": "Accepted", "message": "secret-ish detail"}

    mcp.add_tool(submit, name="submit", annotations=ToolAnnotations(destructive_hint=False))
    async with Client(mcp) as c:
        await c.call_tool("submit", {})
        await c.call_tool("peek", {})
    results = {e["tool"]: e for e in sink.events if e["event"] == "result"}
    assert results["submit"]["result"] == {"task_id": "t-1"}
    assert "result" not in results["peek"]
