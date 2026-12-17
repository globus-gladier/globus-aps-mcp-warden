"""The MCP-facing half of the package: one `tools/call` interceptor in front of any server.

    warden = Warden(load_config("warden.yaml"))
    resolver = AnnotationResolver()
    mcp = MCPServer("my-server", extensions=[WardenExtension(warden, resolver)])
    resolver.bind(mcp)

A server whose tool names don't say what will run (for example one that exposes a generic
"call this method" tool) supplies its own Resolver instead.
"""

from typing import Any

from mcp.server.context import CallNext, HandlerResult, ServerRequestContext
from mcp.server.extension import Extension
from mcp.types import CallToolRequestParams, CallToolResult, TextContent

from globus_aps_mcp_warden.elicitation import elicit_approver
from globus_aps_mcp_warden.types import Denied, Resolver
from globus_aps_mcp_warden.warden import Warden

# Ids worth keeping in the audit record of a successful call, so a submission can be tied to the
# Globus task or run it created. Nothing else from the result is recorded.
RESULT_ID_KEYS = ("task_id", "run_id")


def _summarize(result: HandlerResult) -> dict[str, Any] | None:
    data = result.structured_content if isinstance(result, CallToolResult) else None
    if isinstance(data, dict) and isinstance(data.get("data"), dict):
        data = data["data"]
    if not isinstance(data, dict):
        return None
    return {k: data[k] for k in RESULT_ID_KEYS if isinstance(data.get(k), str)}


def _is_error(result: HandlerResult) -> bool:
    if isinstance(result, CallToolResult):
        return bool(result.is_error)
    return isinstance(result, dict) and bool(result.get("isError"))


# Advertised to clients under ServerCapabilities.extensions. SEP-2133 asks for a reverse-DNS prefix
# the publisher owns; replace this placeholder with one before publishing.
EXTENSION_ID = "globus-aps-mcp-warden/warden"


class WardenExtension(Extension):
    identifier = EXTENSION_ID

    def __init__(self, warden: Warden, resolver: Resolver) -> None:
        self._guard = warden
        self._resolver = resolver

    async def intercept_tool_call(
        self,
        params: CallToolRequestParams,
        ctx: ServerRequestContext[Any, Any],
        call_next: CallNext,
    ) -> HandlerResult:
        call = await self._resolver(params.name, params.arguments or {})
        if call is None:
            return await call_next(ctx)

        async def execute() -> HandlerResult:
            return await call_next(ctx)

        try:
            return await self._guard.run(
                call,
                execute,
                approver=elicit_approver(ctx),
                is_failure=_is_error,
                summarize=_summarize,
            )
        except Denied as denied:
            return CallToolResult(
                content=[TextContent(type="text", text=str(denied))], is_error=True
            )
