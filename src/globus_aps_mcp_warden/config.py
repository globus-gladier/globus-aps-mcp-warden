"""The warden config file: policy as data, kept separate from tool definitions."""

import re
import uuid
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


ANY = "any"
ANY_FLOW = ANY  # kept for readability where flows are meant
ANY_INDEX = ANY

# The kinds of rule that grant access levels, and the levels each allows.
GRANT_KINDS: dict[str, tuple[str, ...]] = {
    "index": ("read", "write", "admin"),
    "compute_endpoint": ("run", "manage"),
    "function": ("run", "manage"),
    "group": ("read", "members", "manage"),
    "gcs_endpoint": ("read", "manage"),
}
KINDS = ("collection", "flow", *GRANT_KINDS)


class ResourceRule(BaseModel):
    """One thing a caller may use, named by exactly one kind key.

    Any rule may have a `name`: a label for people, shown in reports. It is never matched.

    - `collection`: the parent directories the caller may read and write within that collection.
      Access is explicit: `write` does not imply `read`. Prefixes must be absolute paths.
    - `flow`: a flow the caller may run, by id, or `any` to allow every flow (for setups that limit
      other resources but keep flows open). Flow rules grant nothing else, so no `read`/`write`.
    - `gcs_endpoint`: the hostname of a Globus Connect Server install (such as
      abc123.data.globus.org, with no scheme or path), or `any`, with `access: [read, manage]`.
      Tokens are sent to that host, so an unlisted host is refused.
    - `index`, `compute_endpoint`, `function`, `group`: an id, or `any` for every one, with `access`
      saying what may be done to it (index: read, write, admin; compute_endpoint and function: run,
      manage; group: read, members, manage). Levels are explicit and imply nothing: `write` is not
      `read`, and `manage`/`admin` are not `run`/`read`.
      Whatever doesn't exist yet (a call that creates one) is allowed only by `any` with the
      matching access.
    """

    model_config = _STRICT
    name: str | None = None  # a label for people; never used to match anything
    collection: str | None = None
    flow: str | None = None
    index: str | None = None
    compute_endpoint: str | None = None
    function: str | None = None
    group: str | None = None
    gcs_endpoint: str | None = None
    read: list[str] = []
    write: list[str] = []
    access: list[str] = []  # for index, compute_endpoint and function rules only

    @property
    def kind(self) -> str:
        return next(k for k in KINDS if getattr(self, k) is not None)

    @model_validator(mode="after")
    def _check(self) -> "ResourceRule":
        named = [k for k in KINDS if getattr(self, k) is not None]
        if len(named) != 1:
            raise ValueError(f"a resource rule needs exactly one of: {', '.join(KINDS)}")
        kind = named[0]
        if self.access and kind not in GRANT_KINDS:
            raise ValueError(f"'access' is not used by {kind} rules")
        if kind in GRANT_KINDS:
            self._check_grant(kind)
        elif kind == "flow":
            self._check_flow(self.flow or "")
        else:
            self._check_collection()
        return self

    def _check_collection(self) -> None:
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

    def _check_grant(self, kind: str) -> None:
        value = getattr(self, kind)
        if self.read or self.write:
            raise ValueError(f"a {kind} rule takes 'access', not read/write lists")
        allowed = GRANT_KINDS[kind]
        if not self.access:
            raise ValueError(
                f"{kind} {value!r} grants nothing; list 'access' ({', '.join(allowed)})"
            )
        if unknown := [a for a in self.access if a not in allowed]:
            raise ValueError(f"{kind} access must be from {list(allowed)}, not {unknown}")
        if kind == "gcs_endpoint":
            _check_host(value)
        else:
            _check_id(kind, value)

    def _check_flow(self, flow: str) -> None:
        if self.read or self.write:
            raise ValueError("a flow rule can't have 'read' or 'write'; it only allows running")
        _check_id("flow", flow)


_HOST = re.compile(r"[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?")


def _check_host(value: str) -> None:
    if value.casefold() != ANY and not _HOST.fullmatch(value):
        raise ValueError(
            f"gcs_endpoint must be a hostname with no scheme, port or path, or {ANY!r}: {value!r}"
        )


def _check_id(kind: str, value: str) -> None:
    if value.casefold() == ANY:
        return
    try:
        uuid.UUID(value)
    except ValueError:
        raise ValueError(f"{kind} must be an id (UUID) or {ANY!r}, not {value!r}") from None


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
        for kind in KINDS:
            names = [
                str(getattr(r, kind)).casefold() for r in rules if getattr(r, kind) is not None
            ]
            if len(names) != len(set(names)):
                raise ValueError(f"each {kind} may appear only once under 'resources'")
        flows = [r.flow.casefold() for r in rules if r.flow]
        if ANY in flows and len(flows) > 1:
            raise ValueError(f"'flow: {ANY}' already allows every flow; remove the others")
        return self


def load_config(path: Path | str) -> WardenConfig:
    data = yaml.safe_load(Path(path).read_text()) or {}
    return WardenConfig.model_validate(data)
