"""Flow rules: which flows a call may run, by id or `any`."""

import pytest
from pydantic import ValidationError

from globus_aps_mcp_warden import Denied, Resource, ToolCall, Warden, WardenConfig

F1 = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
F2 = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
C1 = "11111111-1111-1111-1111-111111111111"


def warden(*rules, **config) -> Warden:
    return Warden(WardenConfig.model_validate({"resources": list(rules), **config}))


def running(*flows: str, resources: tuple[Resource, ...] = ()) -> ToolCall:
    return ToolCall(
        tool="svc.run_flow", access="write", arguments={}, flows=flows, resources=resources
    )


async def ok():
    return "done"


async def attempt(w: Warden, call: ToolCall) -> str | Denied:
    try:
        return await w.run(call, ok)
    except Denied as denied:
        return denied


@pytest.mark.anyio
async def test_a_listed_flow_runs_and_another_is_refused():
    w = warden({"flow": F1})
    assert await attempt(w, running(F1)) == "done"
    refused = await attempt(w, running(F2))
    assert isinstance(refused, Denied)
    assert refused.rule == "resources (flow not listed)"
    assert F2 in str(refused)


@pytest.mark.anyio
async def test_flow_ids_match_regardless_of_case():
    assert await attempt(warden({"flow": F1.upper()}), running(F1)) == "done"


@pytest.mark.anyio
async def test_any_allows_every_flow_but_paths_are_still_checked():
    w = warden({"flow": "any"}, {"collection": C1, "read": ["/a/"]})
    assert await attempt(w, running(F1, F2)) == "done"
    outside = Resource(C1, "/b/", "read")
    assert isinstance(await attempt(w, running(F1, resources=(outside,))), Denied)


@pytest.mark.anyio
async def test_any_alone_leaves_collections_closed():
    w = warden({"flow": "any"})
    assert isinstance(await attempt(w, running(resources=(Resource(C1, "/a/", "read"),))), Denied)


@pytest.mark.anyio
async def test_a_call_running_several_flows_needs_all_of_them_listed():
    w = warden({"flow": F1})
    assert isinstance(await attempt(w, running(F1, F2)), Denied)


@pytest.mark.anyio
async def test_collection_rules_alone_refuse_every_flow():
    w = warden({"collection": C1, "read": ["/a/"]})
    assert isinstance(await attempt(w, running(F1)), Denied)


@pytest.mark.anyio
async def test_empty_resources_refuse_flows():
    assert isinstance(await attempt(warden(), running(F1)), Denied)


@pytest.mark.anyio
async def test_without_resources_flows_are_not_checked():
    w = Warden(WardenConfig())
    assert await attempt(w, running(F2)) == "done"


@pytest.mark.anyio
async def test_a_refused_flow_uses_no_rate_budget():
    w = Warden(
        WardenConfig.model_validate(
            {"resources": [{"flow": F1}], "rate_limits": [{"tools": ["*"], "limit": 1, "per": 60}]}
        )
    )
    assert isinstance(await attempt(w, running(F2)), Denied)
    assert await attempt(w, running(F1)) == "done"


@pytest.mark.parametrize(
    "rules",
    [
        [{"flow": "not-a-uuid"}],
        [{"flow": F1, "read": ["/a/"]}],
        [{"flow": F1, "collection": C1, "read": ["/a/"]}],
        [{"flow": F1}, {"flow": F1.upper()}],
        [{"flow": "any"}, {"flow": F1}],
        [{"flow": "any"}, {"flow": "ANY"}],
        [{}],
    ],
)
def test_bad_flow_rules_fail_at_load(rules):
    with pytest.raises(ValidationError):
        WardenConfig.model_validate({"resources": rules})


def test_resources_notice_mentions_flows():
    assert "flows" in warden({"flow": "any"}).notice()
