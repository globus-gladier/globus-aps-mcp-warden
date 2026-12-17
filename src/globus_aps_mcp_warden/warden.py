"""Runs a call through policy, rate limits, approval and audit around the real execution."""

import hashlib
import json
import math
import re
import sys
import time
from collections.abc import Awaitable, Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from globus_aps_mcp_warden.audit import AuditSink, JsonlSink
from globus_aps_mcp_warden.config import (
    ANY,
    GRANT_KINDS,
    RateLimitRule,
    Selector,
    WardenConfig,
)
from globus_aps_mcp_warden.paths import segments, within
from globus_aps_mcp_warden.ratelimit import SlidingWindow
from globus_aps_mcp_warden.types import (
    DEFAULT_ACCESS_LEVELS,
    Approver,
    Denied,
    Grant,
    Resource,
    ToolCall,
)

MAX_LOGGED_ARGUMENT_CHARS = 4096
MAX_PROMPTED_ARGUMENT_CHARS = 1500


def describe_arguments(arguments: Any, limit: int) -> str:
    text = json.dumps(arguments, default=str, sort_keys=True)
    return text if len(text) <= limit else text[:limit] + f"... [{len(text)} characters]"


class Warden:
    def __init__(
        self,
        config: WardenConfig | None = None,
        *,
        levels: Sequence[str] = DEFAULT_ACCESS_LEVELS,
        sink: AuditSink | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.config = config or WardenConfig()
        self.levels = tuple(levels)
        self._validate_levels()
        self._windows = [SlidingWindow(r.limit, r.per, clock) for r in self.config.rate_limits]
        audit = self.config.audit
        self._sink = sink or (JsonlSink(audit.file) if audit else None)
        self._clock = clock
        rules = list(enumerate(self.config.resources or ()))
        self._collections = {r.collection.casefold(): (i, r) for i, r in rules if r.collection}
        self._flows = {r.flow.casefold(): i for i, r in rules if r.flow}
        self._grants = {
            kind: {str(getattr(r, kind)).casefold(): (i, r) for i, r in rules if r.kind == kind}
            for kind in GRANT_KINDS
        }

    def _validate_levels(self) -> None:
        cfg = self.config
        named = [cfg.max_access] if cfg.max_access else []
        rules = (*(cfg.allow or ()), *cfg.deny, *cfg.require_approval, *cfg.rate_limits)
        named += [a for rule in rules for a in rule.access]
        named += cfg.audit.fail_closed if cfg.audit else []
        unknown = sorted({a for a in named if a not in self.levels})
        if unknown:
            raise ValueError(f"unknown access level(s) {unknown}; expected one of {self.levels}")

    # -- visibility -----------------------------------------------------------------------

    def _rank(self, access: str) -> int:
        return self.levels.index(access)

    def _policy_rule(self, tool: str, access: str) -> str | None:
        """The rule that forbids this tool outright, if any."""
        cfg = self.config
        if cfg.max_access and self._rank(access) > self._rank(cfg.max_access):
            return f"max_access={cfg.max_access}"
        for i, rule in enumerate(cfg.deny):
            if rule.matches(tool, access):
                return f"deny[{i}]"
        if cfg.allow is not None and not any(rule.matches(tool, access) for rule in cfg.allow):
            return "allow (not listed)"
        return None

    def visible(self, tool: str, access: str) -> bool:
        """Whether a tool should be offered at all. Hiding is guidance for the model and saves
        tokens; `run` enforces the same rules on every call regardless."""
        return self._policy_rule(tool, access) is None

    @property
    def active(self) -> bool:
        """Whether this warden would ever do anything. An inactive warden needs no interceptor."""
        cfg = self.config
        return bool(
            cfg.max_access
            or cfg.allow is not None
            or cfg.deny
            or cfg.require_approval
            or cfg.rate_limits
            or cfg.resources is not None
            or cfg.audit
        )

    def notice(self) -> str:
        """A short note for the model's instructions about behaviour it cannot see in tool
        schemas. It says that approvals and limits exist, never what the rules are."""
        cfg = self.config
        parts = []
        if cfg.require_approval:
            parts.append(
                "Some actions need the user's approval before they run, and the user may decline."
            )
        if cfg.resources is not None:
            parts.append(
                "File access is limited to particular directories on particular collections,"
                " only some flows may be run, and only some search indices, Compute endpoints and"
                " functions may be used. A call that reaches outside them is refused; the error"
                " names what is allowed."
            )
        if cfg.rate_limits:
            parts.append(
                "Calls may be rate limited. If one is refused for that reason, wait as the error"
                " says instead of retrying straight away."
            )
        return " ".join(parts)

    @property
    def hides_tools(self) -> bool:
        cfg = self.config
        return bool(cfg.max_access or cfg.allow is not None or cfg.deny)

    # -- one call ---------------------------------------------------------------------------

    async def run[T](
        self,
        call: ToolCall,
        execute: Callable[[], Awaitable[T]],
        approver: Approver | None = None,
        *,
        is_failure: Callable[[T], bool] | None = None,
        summarize: Callable[[T], dict[str, Any] | None] | None = None,
    ) -> T:
        """Authorize, audit and run one call.

        `is_failure` lets the host say that a *returned* value is a failure (MCP reports tool
        errors as results, not exceptions) so the audit record says "error" rather than "ok".
        `summarize` picks a few identifying facts out of a successful result (such as the id of the
        task a submission created) for the audit record. Calls at the lowest access level (reads)
        are never summarised. It must never raise or return secrets.
        """
        try:
            await self._authorize(call, approver)
        except Denied as denied:
            self._record_quietly(
                call,
                "decision",
                denied.kind,
                rule=denied.rule,
                rule_name=self._rule_name(denied.rule),
                reason=str(denied),
            )
            raise
        self._audit_before_running(call)

        started = self._clock()
        try:
            result = await execute()
        except Exception as e:
            self._record_quietly(call, "result", "error", error=type(e).__name__, started=started)
            raise
        failed = is_failure is not None and is_failure(result)
        # Reads don't create anything, and would only echo the id they were asked about.
        reading = call.access == self.levels[0]
        facts = None if failed or reading else self._summary(summarize, result)
        self._record_quietly(
            call, "result", "error" if failed else "ok", started=started, result=facts
        )
        return result

    @staticmethod
    def _summary[T](summarize: Callable[[T], dict[str, Any] | None] | None, result: T) -> Any:
        if summarize is None:
            return None
        try:
            return summarize(result) or None
        except Exception as e:  # a summary is a convenience; it must never change a result
            print(f"[globus_aps_mcp_warden] result summary failed: {e}", file=sys.stderr)
            return None

    def _rule_name(self, rule: str | None) -> str | None:
        """The `name` of the resource rule a denial refers to, e.g. "resources[1].read"."""
        match = re.match(r"resources\[(\d+)\]", rule or "")
        rules = self.config.resources or []
        return rules[int(match[1])].name if match and int(match[1]) < len(rules) else None

    async def _authorize(self, call: ToolCall, approver: Approver | None) -> None:
        if rule := self._policy_rule(call.tool, call.access):
            raise Denied(
                "denied",
                f"{call.tool} is blocked by this server's policy ({rule}). This is deployment"
                " configuration; do not retry or look for a way around it.",
                rule=rule,
            )

        self._check_resources(call)

        # Limits come before approval so a model cannot flood the user with prompts, and a
        # call that is denied above never uses up any budget.
        self._check_rate_limits(call)

        for i, rule_ in enumerate(self.config.require_approval):
            if rule_.matches(call.tool, call.access):
                await self._ask(call, approver, f"require_approval[{i}]")
                break

    def _check_resources(self, call: ToolCall) -> None:
        if self.config.resources is None:
            return
        for resource in call.resources:
            if (problem := self._resource_problem(resource)) is not None:
                rule, why = problem
                raise Denied(
                    "denied",
                    f"{call.tool} was refused: {why}. This is deployment configuration; do not"
                    " retry or look for a way around it.",
                    rule=rule,
                )
        for flow in call.flows:
            if (problem := self._flow_problem(flow)) is not None:
                rule, why = problem
                raise Denied(
                    "denied",
                    f"{call.tool} was refused: {why}. This is deployment configuration; do not"
                    " retry or look for a way around it.",
                    rule=rule,
                )

        for grant in call.grants:
            if (problem := self._grant_problem(grant)) is not None:
                rule, why = problem
                raise Denied(
                    "denied",
                    f"{call.tool} was refused: {why}. This is deployment configuration; do not"
                    " retry or look for a way around it.",
                    rule=rule,
                )

    def _grant_problem(self, grant: Grant) -> tuple[str, str] | None:
        """(rule, explanation) if this thing may not be used this way, else None."""
        label = "search index" if grant.kind == "index" else grant.kind.replace("_", " ")
        levels = GRANT_KINDS.get(grant.kind)
        if levels is None or grant.access not in levels:
            return "resources (access)", f"{grant.access!r} is not a kind of {label} access"
        known = self._grants[grant.kind]
        found = [f for f in (known.get(grant.id.casefold()), known.get(ANY)) if f is not None]
        if any(grant.access in rule.access for _, rule in found):
            return None
        if not found:
            return (
                f"resources ({grant.kind} not listed)",
                f"{grant.id!r} is not a permitted {label}",
            )
        return (
            f"resources[{found[0][0]}].{grant.access}",
            f"{grant.access} access to {label} {grant.id!r} is not permitted",
        )

    def _flow_problem(self, flow: str) -> tuple[str, str] | None:
        """(rule, explanation) if this flow may not be run, else None."""
        if ANY in self._flows or flow.casefold() in self._flows:
            return None
        return "resources (flow not listed)", f"{flow!r} is not a permitted flow"

    def _resource_problem(self, res: Resource) -> tuple[str, str] | None:
        """(rule, explanation) if this path may not be touched, else None."""
        if res.access not in ("read", "write"):
            return "resources (access)", f"{res.access!r} is not a kind of path access"
        found = self._collections.get(res.collection.casefold())
        if found is None:
            return (
                "resources (collection not listed)",
                f"{res.collection!r} is not a permitted collection",
            )
        index, rule = found
        if not res.literal:
            return (
                f"resources[{index}] (wildcard)",
                f"path {res.path!r} may be expanded by wildcards, which can't be checked",
            )
        parts = segments(res.path)
        if parts is None:
            return (
                f"resources[{index}] (path)",
                f"path {res.path!r} must be absolute (start with '/') and contain no '..'",
            )
        allowed = rule.read if res.access == "read" else rule.write
        if any(within(parts, p) for prefix in allowed if (p := segments(prefix)) is not None):
            return None
        where = ", ".join(allowed) if allowed else "nowhere"
        return (
            f"resources[{index}].{res.access}",
            f"{res.access} access to {res.path!r} on {res.collection!r} is not permitted;"
            f" {res.access} is allowed under: {where}",
        )

    def _check_rate_limits(self, call: ToolCall) -> None:
        matching: list[tuple[int, RateLimitRule, SlidingWindow]] = [
            (i, rule, window)
            for i, (rule, window) in enumerate(
                zip(self.config.rate_limits, self._windows, strict=True)
            )
            if rule.matches(call.tool, call.access)
        ]
        waits = [(window.retry_after(), i, rule) for i, rule, window in matching]
        blocked = [w for w in waits if w[0] > 0]
        if blocked:
            wait, i, rule = max(blocked, key=lambda w: w[0])
            raise Denied(
                "throttled",
                f"Rate limit reached for {call.tool}: {rule.limit} calls per {rule.per:g}s"
                f" (rate_limits[{i}]). Try again in about {math.ceil(wait)}s.",
                rule=f"rate_limits[{i}]",
            )
        for _, _, window in matching:  # only once every applicable limit has room
            window.record()

    async def _ask(self, call: ToolCall, approver: Approver | None, rule: str) -> None:
        if approver is None:
            raise Denied(
                "declined",
                f"{call.tool} needs the user's approval, and this client cannot ask for it,"
                " so it was not run.",
                rule=rule,
            )
        try:
            approved = await approver(call, f"policy requires approval ({rule})")
        except Exception as e:  # any failure to ask is a refusal, never a pass
            raise Denied(
                "declined",
                f"{call.tool} needs the user's approval, but asking failed ({type(e).__name__}),"
                " so it was not run.",
                rule=rule,
            ) from e
        if not approved:
            raise Denied("declined", f"The user declined to approve {call.tool}.", rule=rule)

    # -- audit ----------------------------------------------------------------------------

    def _event(self, call: ToolCall, event: str, outcome: str, **extra: Any) -> dict[str, Any]:
        record: dict[str, Any] = {
            "ts": datetime.now(UTC).isoformat(),
            "call_id": call.call_id,
            "event": event,
            "tool": call.tool,
            "access": call.access,
            "via": call.via,
            "principal": call.principal,
            "outcome": outcome,
        }
        started = extra.pop("started", None)
        if started is not None:
            record["duration_ms"] = round((self._clock() - started) * 1000)
        record |= {k: v for k, v in extra.items() if v is not None}
        audit = self.config.audit
        if event == "decision" and audit and audit.include_arguments:
            text = describe_arguments(call.arguments, MAX_LOGGED_ARGUMENT_CHARS)
            record["arguments"] = (
                json.loads(text) if len(text) <= MAX_LOGGED_ARGUMENT_CHARS else {"truncated": text}
            )
        return record

    def _record_quietly(self, call: ToolCall, event: str, outcome: str, **extra: Any) -> None:
        """Best-effort record. A failing sink must never hide a denial or change a result."""
        if not self._sink:
            return
        try:
            self._sink.emit(self._event(call, event, outcome, **extra))
        except Exception as e:
            print(f"[globus_aps_mcp_warden] audit write failed: {e}", file=sys.stderr)

    def record_session_start(self, *, config_file: Path | str | None = None, **info: Any) -> None:
        """Mark the start of a run in the audit trail, so records from different runs (and the
        configuration each ran under) can be told apart. The hash is of the file's exact bytes
        when `config_file` is given, otherwise of the parsed configuration."""
        if not self._sink:
            return
        if config_file:
            digest = hashlib.sha256(Path(config_file).read_bytes()).hexdigest()
        else:
            digest = hashlib.sha256(self.config.model_dump_json().encode()).hexdigest()
        cfg = self.config
        record = {
            "ts": datetime.now(UTC).isoformat(),
            "event": "session_start",
            "config_file": str(Path(config_file).resolve()) if config_file else None,
            "config_sha256": digest,
            "max_access": cfg.max_access,
            "allow": [t for rule in cfg.allow for t in rule.tools] if cfg.allow else None,
            "resources": (
                [r.name or "(unnamed)" for r in cfg.resources]
                if cfg.resources is not None
                else None
            ),
            **info,
        }
        try:
            self._sink.emit({k: v for k, v in record.items() if v is not None})
        except Exception as e:
            print(f"[globus_aps_mcp_warden] audit write failed: {e}", file=sys.stderr)

    def _audit_before_running(self, call: ToolCall) -> None:
        """Record the decision to run. For fail-closed access levels, no record means no run."""
        if not self._sink:
            return
        audit = self.config.audit
        fail_closed = bool(audit) and call.access in audit.fail_closed  # type: ignore[union-attr]
        try:
            self._sink.emit(self._event(call, "decision", "allowed"))
        except Exception as e:
            print(f"[globus_aps_mcp_warden] audit write failed: {e}", file=sys.stderr)
            if fail_closed:
                raise Denied(
                    "audit_unavailable",
                    f"{call.tool} was not run because the audit log is unavailable.",
                ) from e


__all__ = ["Warden", "Selector", "describe_arguments"]
