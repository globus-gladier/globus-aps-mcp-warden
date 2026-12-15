"""The warden config file: policy as data, kept separate from tool definitions."""

import uuid
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from globus_aps_mcp_warden.paths import segments

_STRICT = ConfigDict(extra="forbid")


class Selector(BaseModel):
    """Picks calls by access level and/or tool id glob. Both given means both must match."""

    model_config = _STRICT
    access: list[str] = []
    tools: list[str] = []

    @model_validator(mode="after")
    def _not_empty(self) -> "Selector":
        if not self.access and not self.tools:
            raise ValueError("a rule needs 'access' and/or 'tools' (use tools: ['*'] for all)")
        return self

    def matches(self, tool: str, access: str) -> bool:
        return (not self.access or access in self.access) and (
            not self.tools or any(fnmatchcase(tool, glob) for glob in self.tools)
        )


class RateLimitRule(Selector):
    """At most `limit` calls per `per` seconds, shared by every call the selector matches."""

    limit: int = Field(gt=0)
    per: float = Field(gt=0)


ANY_FLOW = "any"
ANY_INDEX = "any"


class ResourceRule(BaseModel):
    """One thing a caller may use, named by exactly one kind key.

    - `collection`: the parent directories the caller may read and write within that collection.
      Access is explicit: `write` does not imply `read`. Prefixes must be absolute paths.
    - `flow`: a flow the caller may run, by id, or `any` to allow every flow (for setups that limit
      other resources but keep flows open). Flow rules grant nothing else, so no `read`/`write`.
    - `index`: a search index, by id, or `any` for every index, with `access: [read, write]` saying
      what may be done to it. Access is explicit: `write` does not imply `read`, and `admin`
      (changing or deleting the index, managing its roles, creating new ones) implies neither.
      Deleting entries is writing.

    New kinds (such as `compute_endpoint`) can be added without changing existing rules.
    """

    model_config = _STRICT
    collection: str | None = None
    flow: str | None = None
    index: str | None = None
    read: list[str] = []
    write: list[str] = []
    access: list[Literal["read", "write", "admin"]] = []  # for `index` rules only

    @model_validator(mode="after")
    def _check(self) -> "ResourceRule":
        kinds = [k for k in (self.collection, self.flow, self.index) if k is not None]
        if len(kinds) != 1:
            raise ValueError("a resource rule needs exactly one of: collection, flow, index")
        if self.access and self.index is None:
            raise ValueError("'access' is only for index rules; collections use read/write")
        if self.index is not None:
            self._check_index(self.index)
            return self
        if self.flow is not None:
            self._check_flow(self.flow)
            return self
        if not self.collection:
            raise ValueError("'collection' must not be empty")
        if not (self.read or self.write):
            raise ValueError(
                f"collection {self.collection!r} grants nothing; remove it or list directories"
            )
        for prefix in (*self.read, *self.write):
            if segments(prefix) is None:
                raise ValueError(
                    f"{prefix!r} must be an absolute path (starting with '/') without '..'"
                )
        return self

    def _check_index(self, index: str) -> None:
        if self.read or self.write:
            raise ValueError("an index rule takes 'access: [read, write]', not read/write lists")
        if not self.access:
            raise ValueError(f"index {index!r} grants nothing; list 'access'")
        if index.casefold() != ANY_INDEX:
            try:
                uuid.UUID(index)
            except ValueError:
                raise ValueError(
                    f"index must be an index id (UUID) or {ANY_INDEX!r}, not {index!r}"
                ) from None

    def _check_flow(self, flow: str) -> None:
        if self.read or self.write:
            raise ValueError("a flow rule can't have 'read' or 'write'; it only allows running")
        if flow.casefold() != ANY_FLOW:
            try:
                uuid.UUID(flow)
            except ValueError:
                raise ValueError(
                    f"flow must be a flow id (UUID) or {ANY_FLOW!r}, not {flow!r}"
                ) from None


class AuditConfig(BaseModel):
    model_config = _STRICT
    file: Path | None = None  # JSON lines; stderr when unset
    include_arguments: bool = True
    # Calls at these access levels do not run if their audit record can't be written.
    fail_closed: list[str] = ["write", "destructive"]


class WardenConfig(BaseModel):
    model_config = _STRICT
    max_access: str | None = None
    # Absent: no allowlist. Present: only matching calls may run (so `allow: []` allows nothing).
    # `deny` and `max_access` still apply on top.
    allow: list[Selector] | None = None
    deny: list[Selector] = []
    require_approval: list[Selector] = []
    rate_limits: list[RateLimitRule] = []
    # Absent: nothing here is checked. Present: every path a call touches must lie under a
    # directory listed here for its collection, and every flow it runs must be listed (or `any`
    # flow allowed). A collection or flow that is not listed is refused (`resources: []`
    # refuses every call that touches a path or runs a flow).
    resources: list[ResourceRule] | None = None
    audit: AuditConfig | None = None  # absent: no audit trail

    @model_validator(mode="after")
    def _unique(self) -> "WardenConfig":
        rules = self.resources or []
        collections = [r.collection.casefold() for r in rules if r.collection]
        flows = [r.flow.casefold() for r in rules if r.flow]
        if len(collections) != len(set(collections)):
            raise ValueError("each collection may appear only once under 'resources'")
        if len(flows) != len(set(flows)):
            raise ValueError("each flow may appear only once under 'resources'")
        if ANY_FLOW in flows and len(flows) > 1:
            raise ValueError(f"'flow: {ANY_FLOW}' already allows every flow; remove the others")
        indices = [r.index.casefold() for r in rules if r.index]
        if len(indices) != len(set(indices)):
            raise ValueError("each index may appear only once under 'resources'")
        return self


def load_config(path: Path | str) -> WardenConfig:
    data = yaml.safe_load(Path(path).read_text()) or {}
    return WardenConfig.model_validate(data)
