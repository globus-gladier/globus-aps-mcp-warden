"""The warden config file: policy as data, kept separate from tool definitions."""

from fnmatch import fnmatchcase
from pathlib import Path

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


class ResourceRule(BaseModel):
    """The parent directories a caller may read and write within one collection.

    A rule names what it covers with exactly one kind key (only `collection` exists so far; others,
    such as `compute_endpoint`, can be added without changing existing rules).
    Access is explicit: `write` does not imply `read`. Prefixes must be absolute paths.
    """

    model_config = _STRICT
    collection: str | None = None
    read: list[str] = []
    write: list[str] = []

    @model_validator(mode="after")
    def _check(self) -> "ResourceRule":
        if not self.collection:
            raise ValueError("a resource rule needs exactly one of: collection")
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
    # Absent: paths are not checked. Present: every path a call touches must lie under a
    # directory listed here for its collection, and a collection that is not listed is refused
    # (`resources: []` refuses every call that touches a path).
    resources: list[ResourceRule] | None = None
    audit: AuditConfig | None = None  # absent: no audit trail

    @model_validator(mode="after")
    def _unique_collections(self) -> "WardenConfig":
        collections = [(r.collection or "").casefold() for r in self.resources or ()]
        if len(collections) != len(set(collections)):
            raise ValueError("each collection may appear only once under 'resources'")
        return self


def load_config(path: Path | str) -> WardenConfig:
    data = yaml.safe_load(Path(path).read_text()) or {}
    return WardenConfig.model_validate(data)
