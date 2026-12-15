"""The vocabulary shared by every part of the package. Nothing here knows about MCP or Globus."""

import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

DEFAULT_ACCESS_LEVELS = ("read", "write", "destructive")


@dataclass(frozen=True)
class Resource:
    """A path a call reads or writes, and the collection the path is relative to."""

    collection: str
    path: str
    access: str  # "read" or "write"; deleting counts as writing
    # False when the path may be expanded by the receiver (wildcards), so it can't be checked.
    literal: bool = True


@dataclass(frozen=True)
class IndexUse:
    """A search index a call uses. Deleting entries counts as writing; changing or deleting the
    index itself, managing its roles, or creating one is "admin"."""

    index: str
    access: str  # "read", "write" or "admin"


@dataclass(frozen=True)
class ToolCall:
    """A neutral description of one tool invocation, as seen by policy, limits and audit."""

    tool: str  # canonical id, e.g. "globus_sdk.TransferClient.submit_delete"
    access: str  # one of the warden's access levels, lowest to highest impact
    arguments: Mapping[str, Any]  # the arguments that will actually be used, after defaults
    via: str = "direct"  # how the model reached it (host-defined, e.g. direct | deferred)
    principal: str | None = None  # who is acting, when the host knows
    call_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    # Everything the call reads or writes, when the host can say. Checked against `resources`.
    resources: tuple[Resource, ...] = ()
    # The ids of flows this call will start or act on. Checked against `flow` rules.
    flows: tuple[str, ...] = ()
    # The search indices this call reads or writes. Checked against `index` rules.
    indices: tuple[IndexUse, ...] = ()


DenialKind = Literal["denied", "throttled", "declined", "audit_unavailable"]


class Denied(Exception):
    """A call was stopped before it ran. The message is written for the model that made the call."""

    def __init__(self, kind: DenialKind, message: str, *, rule: str | None = None) -> None:
        super().__init__(message)
        self.kind = kind
        self.rule = rule


# Asks a human (or whatever stands in for one) about exactly this call. It must not be something
# the calling model can answer itself. The str is the reason approval is needed.
Approver = Callable[[ToolCall, str], Awaitable[bool]]

# Tells the warden which ToolCall a raw `tools/call` (tool name + the model's arguments) amounts to.
# Return None only when the call cannot execute anything (e.g. an unknown tool name): a None call
# is passed through unguarded. When in doubt, return the most restrictive reading, not None.
Resolver = Callable[[str, Mapping[str, Any]], Awaitable[ToolCall | None]]
