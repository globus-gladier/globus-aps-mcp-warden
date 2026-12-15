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
class Grant:
    """A named thing a call uses in some way, checked against the rule for that kind.

    - kind "index" (a search index): access "read", "write" or "admin". Deleting entries is
      writing; changing or deleting the index, managing its roles, or creating one is admin.
    - kind "compute_endpoint": access "run" (send tasks to it) or "manage" (change, lock, delete
      or register one).
    - kind "function" (a Compute function): access "run" or "manage" (delete or register one).
    - kind "group" (a Globus group): access "read" (see it and its members), "members" (add, invite,
      remove or change members) or "manage" (change or delete the group, or create one).

    - kind "gcs_endpoint" (a Globus Connect Server install, by hostname): access "read" or "manage"
      (change its collections or roles).

    Something that doesn't exist yet (a call that creates one) is reported with an id no rule can
    list, so only an `any` rule with that access allows it.
    """

    kind: str
    id: str
    access: str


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
    # Search indices, Compute endpoints and functions this call uses. Checked against the rules of
    # the same kind.
    grants: tuple[Grant, ...] = ()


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
