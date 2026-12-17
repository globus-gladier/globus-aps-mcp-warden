"""The warden package on its own: no MCP server, no Globus."""

import json

import pytest

from globus_aps_mcp_warden import Denied, ToolCall, Warden, WardenConfig, load_config

DELETE = "svc.Client.delete_things"
GET = "svc.Client.get_thing"


class Sink:
    def __init__(self, fail: bool = False) -> None:
        self.events: list[dict] = []
        self.fail = fail

    def emit(self, event: dict) -> None:
        if self.fail:
            raise OSError("disk full")
        self.events.append(event)


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def warden(sink=None, clock=None, **config) -> Warden:
    kwargs = {"sink": sink} if sink else {}
    if clock:
        kwargs["clock"] = clock
    return Warden(WardenConfig.model_validate(config), **kwargs)


def call(tool=GET, access="read", **arguments) -> ToolCall:
    return ToolCall(tool=tool, access=access, arguments=arguments)


async def ok():
    return "done"


async def never():
    raise AssertionError("must not run")


# -- policy ------------------------------------------------------------------------------


@pytest.mark.anyio
async def test_no_config_allows_everything():
    assert await Warden().run(call(DELETE, "destructive"), ok) == "done"


@pytest.mark.anyio
async def test_max_access_denies_and_hides():
    g = warden(max_access="write")
    assert g.visible(GET, "read") and not g.visible(DELETE, "destructive")
    with pytest.raises(Denied, match="max_access=write") as e:
        await g.run(call(DELETE, "destructive"), never)
    assert e.value.kind == "denied"


@pytest.mark.anyio
async def test_deny_by_glob_and_by_access():
    g = warden(deny=[{"tools": ["svc.Client.delete_*"]}, {"access": ["write"], "tools": ["a.*"]}])
    with pytest.raises(Denied, match=r"deny\[0\]"):
        await g.run(call(DELETE, "destructive"), never)
    assert not g.visible("a.b", "write") and g.visible("a.b", "read")  # both fields must match
    assert await g.run(call(GET), ok) == "done"


def test_selector_needs_something_to_select():
    with pytest.raises(ValueError, match="needs 'access' and/or 'tools'"):
        WardenConfig.model_validate({"deny": [{}]})


def test_unknown_access_level_in_config_is_an_error():
    with pytest.raises(ValueError, match=r"unknown access level.*'wrtie'"):
        warden(max_access="wrtie")


def test_unknown_keys_in_config_are_errors():
    with pytest.raises(ValueError):
        WardenConfig.model_validate({"rate_limit": []})  # typo for rate_limits


# -- allowlist -----------------------------------------------------------------------------


@pytest.mark.anyio
async def test_allowlist_denies_everything_not_listed():
    g = warden(allow=[{"tools": ["svc.Client.get_*"]}])
    assert g.visible(GET, "read") and not g.visible("svc.Client.brand_new_read", "read")
    assert await g.run(call(GET), ok) == "done"
    with pytest.raises(Denied, match=r"allow \(not listed\)") as e:
        await g.run(call("svc.Client.brand_new_read"), never)
    assert e.value.kind == "denied"


@pytest.mark.anyio
async def test_deny_and_max_access_still_win_over_allow():
    g = warden(
        allow=[{"tools": ["svc.Client.*"]}],
        deny=[{"tools": [DELETE]}],
        max_access="write",
    )
    with pytest.raises(Denied, match=r"deny\[0\]"):
        await g.run(call(DELETE, "write"), never)
    with pytest.raises(Denied, match="max_access=write"):
        await g.run(call("svc.Client.nuke", "destructive"), never)
    assert await g.run(call(GET), ok) == "done"


def test_allow_selectors_can_use_access_levels():
    g = warden(allow=[{"access": ["read"]}])
    assert g.visible("anything", "read") and not g.visible("anything", "write")


def test_empty_allow_list_allows_nothing_but_absent_allow_restricts_nothing():
    assert not warden(allow=[]).visible(GET, "read")
    assert warden().visible(GET, "read") and not Warden().active
    assert warden(allow=[]).active and warden(allow=[]).hides_tools


def test_allow_rules_are_validated_like_the_others():
    with pytest.raises(ValueError, match="unknown access level"):
        warden(allow=[{"access": ["wrtie"]}])
    with pytest.raises(ValueError, match="needs 'access' and/or 'tools'"):
        WardenConfig.model_validate({"allow": [{}]})


@pytest.mark.anyio
async def test_allowlist_denials_are_audited_with_their_rule():
    sink = Sink()
    g = warden(sink, audit={}, allow=[{"tools": [GET]}])
    with pytest.raises(Denied):
        await g.run(call("svc.Client.other"), never)
    assert sink.events[0]["outcome"] == "denied" and sink.events[0]["rule"] == "allow (not listed)"


# -- notice for the model ---------------------------------------------------------------------


def test_notice_mentions_only_what_is_configured_and_never_the_rules():
    assert warden().notice() == ""
    assert warden(deny=[{"tools": ["x"]}]).notice() == ""  # hiding is the host's to explain
    approval = warden(require_approval=[{"tools": ["secret.tool"]}]).notice()
    limits = warden(rate_limits=[{"tools": ["*"], "limit": 7, "per": 90}]).notice()
    assert "approval" in approval and "rate limited" not in approval
    assert "rate limited" in limits and "approval" not in limits
    assert "secret.tool" not in approval and "7" not in limits and "90" not in limits
    both = warden(
        require_approval=[{"access": ["write"]}],
        rate_limits=[{"tools": ["*"], "limit": 1, "per": 1}],
    )
    assert "approval" in both.notice() and "rate limited" in both.notice()


# -- rate limits ----------------------------------------------------------------------------


@pytest.mark.anyio
async def test_rate_limit_blocks_then_recovers():
    clock = Clock()
    g = warden(clock=clock, rate_limits=[{"tools": ["*"], "limit": 2, "per": 60}])
    await g.run(call(), ok)
    await g.run(call(), ok)
    with pytest.raises(Denied, match=r"2 calls per 60s.*about 60s") as e:
        await g.run(call(), never)
    assert e.value.kind == "throttled"
    clock.now += 61
    assert await g.run(call(), ok) == "done"


@pytest.mark.anyio
async def test_limit_is_shared_by_everything_its_selector_matches():
    g = warden(rate_limits=[{"access": ["destructive"], "limit": 1, "per": 60}])
    await g.run(call("a", "destructive"), ok)
    with pytest.raises(Denied):
        await g.run(call("b", "destructive"), never)
    assert await g.run(call("c", "read"), ok) == "done"  # other access levels unaffected


@pytest.mark.anyio
async def test_a_blocked_call_uses_no_budget_in_other_limits():
    g = warden(
        rate_limits=[
            {"tools": ["*"], "limit": 2, "per": 60},
            {"access": ["destructive"], "limit": 1, "per": 60},
        ]
    )
    await g.run(call(DELETE, "destructive"), ok)
    for _ in range(3):  # each blocked by the destructive limit
        with pytest.raises(Denied):
            await g.run(call(DELETE, "destructive"), never)
    # the global limit has only been charged once, so a read still fits
    assert await g.run(call(GET), ok) == "done"


@pytest.mark.anyio
async def test_denied_calls_use_no_rate_limit_budget():
    g = warden(deny=[{"tools": [DELETE]}], rate_limits=[{"tools": ["*"], "limit": 1, "per": 60}])
    for _ in range(3):
        with pytest.raises(Denied, match="deny"):
            await g.run(call(DELETE, "destructive"), never)
    assert await g.run(call(GET), ok) == "done"


# -- approval --------------------------------------------------------------------------------


def approver(answer: bool | Exception):
    asked: list[tuple[ToolCall, str]] = []

    async def approve(c: ToolCall, reason: str) -> bool:
        asked.append((c, reason))
        if isinstance(answer, Exception):
            raise answer
        return answer

    approve.asked = asked  # type: ignore[attr-defined]
    return approve


@pytest.mark.anyio
async def test_approval_granted_runs_and_is_asked_about_this_exact_call():
    g = warden(require_approval=[{"access": ["destructive"]}])
    a = approver(True)
    assert await g.run(call(DELETE, "destructive", id="x"), ok, a) == "done"
    asked_call, reason = a.asked[0]
    assert asked_call.arguments == {"id": "x"} and "require_approval[0]" in reason


@pytest.mark.anyio
async def test_approval_declined_does_not_run():
    g = warden(require_approval=[{"access": ["destructive"]}])
    with pytest.raises(Denied, match="declined") as e:
        await g.run(call(DELETE, "destructive"), never, approver(False))
    assert e.value.kind == "declined"


@pytest.mark.anyio
@pytest.mark.parametrize("answerer", [None, approver(RuntimeError("no elicitation"))])
async def test_approval_that_cannot_be_asked_fails_closed(answerer):
    g = warden(require_approval=[{"access": ["destructive"]}])
    with pytest.raises(Denied, match="not run"):
        await g.run(call(DELETE, "destructive"), never, answerer)


@pytest.mark.anyio
async def test_calls_not_needing_approval_never_ask():
    g = warden(require_approval=[{"access": ["destructive"]}])
    a = approver(False)
    assert await g.run(call(GET), ok, a) == "done" and a.asked == []


@pytest.mark.anyio
async def test_rate_limit_applies_before_approval_so_prompts_cannot_be_flooded():
    g = warden(
        require_approval=[{"access": ["write"]}],
        rate_limits=[{"access": ["write"], "limit": 1, "per": 60}],
    )
    a = approver(False)
    with pytest.raises(Denied, match="declined"):
        await g.run(call("w", "write"), never, a)
    with pytest.raises(Denied, match="Rate limit"):
        await g.run(call("w", "write"), never, a)
    assert len(a.asked) == 1


# -- audit -------------------------------------------------------------------------------------


@pytest.mark.anyio
async def test_audit_records_decision_then_result_linked_by_call_id():
    sink = Sink()
    g = warden(sink, audit={})
    await g.run(call(GET, "read", id="x"), ok)
    decision, result = sink.events
    assert decision["event"] == "decision" and decision["outcome"] == "allowed"
    assert decision["arguments"] == {"id": "x"}
    assert result["event"] == "result" and result["outcome"] == "ok" and "duration_ms" in result
    assert decision["call_id"] == result["call_id"]
    assert "arguments" not in result


@pytest.mark.anyio
async def test_audit_records_denials_and_errors():
    sink = Sink()
    g = warden(sink, audit={}, deny=[{"tools": [DELETE]}])
    with pytest.raises(Denied):
        await g.run(call(DELETE, "destructive"), never)

    async def boom():
        raise KeyError("x")

    with pytest.raises(KeyError):
        await g.run(call(GET), boom)
    denied, _, failed = sink.events
    assert denied["outcome"] == "denied" and denied["rule"] == "deny[0]"
    assert failed["outcome"] == "error" and failed["error"] == "KeyError"
    assert "x" not in json.dumps(failed)  # error messages are not copied into the log


@pytest.mark.anyio
async def test_arguments_can_be_left_out_and_large_ones_are_truncated():
    sink = Sink()
    await warden(sink, audit={"include_arguments": False}).run(call(a=1), ok)
    assert "arguments" not in sink.events[0]

    sink = Sink()
    await warden(sink, audit={}).run(call(items=["x" * 50] * 500), ok)
    assert list(sink.events[0]["arguments"]) == ["truncated"]


@pytest.mark.anyio
async def test_audit_failure_blocks_write_and_destructive_but_not_reads():
    g = warden(Sink(fail=True), audit={})
    assert await g.run(call(GET, "read"), ok) == "done"
    for access in ("write", "destructive"):
        with pytest.raises(Denied, match="audit log is unavailable") as e:
            await g.run(call("x", access), never)
        assert e.value.kind == "audit_unavailable"


@pytest.mark.anyio
async def test_audit_failure_never_hides_a_denial_or_changes_a_result():
    g = warden(Sink(fail=True), audit={}, deny=[{"tools": [DELETE]}])
    with pytest.raises(Denied, match="blocked by this server's policy"):
        await g.run(call(DELETE, "destructive"), never)


def test_load_config_reads_yaml(tmp_path):
    f = tmp_path / "g.yaml"
    f.write_text(
        "max_access: write\ndeny:\n  - tools: ['a.*']\n"
        "rate_limits:\n  - access: [read]\n    limit: 5\n    per: 10\n"
    )
    cfg = load_config(f)
    assert cfg.max_access == "write" and cfg.rate_limits[0].limit == 5


# -- audit: names, result summaries, session start ----------------------------------------------

C1 = "6c54cade-bde5-45c1-bdea-f4bd71dba2cc"


@pytest.mark.anyio
async def test_a_resource_denial_records_the_rules_name_but_keeps_the_rule_id():
    from globus_aps_mcp_warden import Resource

    sink = Sink()
    g = warden(
        sink,
        audit={},
        resources=[{"name": "Tutorial 1", "collection": C1, "read": ["/a/"]}],
    )
    c = ToolCall(
        tool=GET,
        access="read",
        arguments={},
        resources=(Resource(collection=C1, path="/b/", access="read"),),
    )
    with pytest.raises(Denied):
        await g.run(c, ok)
    (event,) = sink.events
    assert event["rule"] == "resources[0].read"
    assert event["rule_name"] == "Tutorial 1"


@pytest.mark.anyio
async def test_unnamed_rules_and_other_denials_have_no_rule_name():
    sink = Sink()
    g = warden(sink, audit={}, deny=[{"tools": [DELETE]}])
    with pytest.raises(Denied):
        await g.run(call(DELETE, "destructive"), ok)
    assert "rule_name" not in sink.events[0]


@pytest.mark.anyio
async def test_a_summary_is_added_to_the_result_record_only_on_success():
    sink = Sink()
    g = warden(sink, audit={})
    await g.run(call(GET, "write"), ok, summarize=lambda _: {"task_id": "t1"})
    assert sink.events[1]["result"] == {"task_id": "t1"}

    sink.events.clear()
    await g.run(call(GET, "read"), ok, summarize=lambda _: {"task_id": "t1"})
    assert "result" not in sink.events[1]  # reads only echo the id they were asked about

    sink.events.clear()
    await g.run(
        call(GET, "write"), ok, is_failure=lambda _: True, summarize=lambda _: {"task_id": "t1"}
    )
    assert "result" not in sink.events[1]


@pytest.mark.anyio
async def test_a_failing_summary_never_changes_the_result():
    sink = Sink()
    g = warden(sink, audit={})

    def boom(_):
        raise RuntimeError("nope")

    assert await g.run(call(GET, "write"), ok, summarize=boom) == "done"
    assert sink.events[1]["outcome"] == "ok" and "result" not in sink.events[1]


def test_session_start_identifies_the_run_and_its_configuration(tmp_path):
    cfg = tmp_path / "warden.yaml"
    cfg.write_text(
        "max_access: write\nresources:\n  - {name: One, collection: " + C1 + ", read: [/a/]}\n"
    )
    sink = Sink()
    g = Warden(load_config(cfg), sink=sink)
    g.record_session_start(config_file=cfg, server="x 1.0")
    (event,) = sink.events
    assert event["event"] == "session_start" and event["server"] == "x 1.0"
    assert event["config_file"] == str(cfg.resolve())
    assert len(event["config_sha256"]) == 64
    assert event["max_access"] == "write" and event["resources"] == ["One"]
    assert "call_id" not in event


def test_session_start_without_a_file_hashes_the_parsed_config_and_needs_a_sink():
    sink = Sink()
    warden(sink, audit={}).record_session_start()
    assert "config_file" not in sink.events[0] and len(sink.events[0]["config_sha256"]) == 64
    warden(audit={}).record_session_start()  # no sink: nothing happens, nothing raises


@pytest.mark.anyio
async def test_the_wait_is_rounded_up_never_to_zero():
    clock = Clock()
    g = warden(clock=clock, rate_limits=[{"tools": ["*"], "limit": 1, "per": 5}])
    await g.run(call(), ok)
    clock.now += 4.8  # 0.2s left on the window
    with pytest.raises(Denied, match="about 1s"):
        await g.run(call(), ok)
