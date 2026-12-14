"""Ready-made resolvers for servers whose tool names are the whole story."""

from collections.abc import Mapping, Sequence
from typing import Any, Protocol

from mcp.types import Tool, ToolAnnotations

from globus_aps_mcp_warden.types import DEFAULT_ACCESS_LEVELS, ToolCall


class ToolLister(Protocol):
    async def list_tools(self) -> list[Tool]: ...


def access_from_annotations(annotations: ToolAnnotations | None, default: str) -> str:
    """Map MCP's own hints onto an access level. Absent hints mean `default`, following the MCP
    spec, where a tool that isn't marked read-only is destructive unless it says otherwise."""
    if annotations is None:
        return default
    if annotations.read_only_hint:
        return "read"
    if annotations.destructive_hint is False:
        return "write"
    if annotations.destructive_hint:
        return "destructive"
    return default


class AnnotationResolver:
    """Treat each tool as itself, with its access level taken from its annotations.

    Works for any server with no changes to its tools. Extensions are fixed when the server is
    built, so the server is attached afterwards with `bind`.
    """

    def __init__(
        self, *, default_access: str = "destructive", levels: Sequence[str] = DEFAULT_ACCESS_LEVELS
    ) -> None:
        if default_access not in levels:
            raise ValueError(f"default_access must be one of {tuple(levels)}")
        self._default = default_access
        self._server: ToolLister | None = None

    def bind(self, server: ToolLister) -> None:
        self._server = server

    async def __call__(self, name: str, arguments: Mapping[str, Any]) -> ToolCall | None:
        if self._server is None:
            raise RuntimeError("AnnotationResolver.bind(server) was never called")
        tool = next((t for t in await self._server.list_tools() if t.name == name), None)
        if tool is None:
            return None  # nothing by this name exists, so nothing can run
        access = access_from_annotations(tool.annotations, self._default)
        return ToolCall(tool=name, access=access, arguments=arguments)
