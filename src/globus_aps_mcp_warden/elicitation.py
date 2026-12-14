"""Approval through MCP elicitation: the client shows the user a prompt the model cannot answer."""

from typing import Any

from mcp.server.context import ServerRequestContext
from mcp.server.elicitation import elicit_with_validation
from pydantic import BaseModel, Field

from globus_aps_mcp_warden.types import Approver, ToolCall
from globus_aps_mcp_warden.warden import MAX_PROMPTED_ARGUMENT_CHARS, describe_arguments


class _Approval(BaseModel):
    approve: bool = Field(description="Allow this call to run")


def elicit_approver(ctx: ServerRequestContext[Any, Any]) -> Approver:
    """Approver for one request. Shows the real arguments, not a model-written explanation, so
    the user approves what will actually run. Raises if the client can't be asked, which the
    warden treats as a refusal."""

    async def approve(call: ToolCall, reason: str) -> bool:
        args = describe_arguments(call.arguments, MAX_PROMPTED_ARGUMENT_CHARS)
        result = await elicit_with_validation(
            session=ctx.session,
            message=f"Allow {call.tool} ({call.access})?\n{args}\n[{reason}]",
            schema=_Approval,
            related_request_id=ctx.request_id,
        )
        return result.action == "accept" and result.data.approve

    return approve
