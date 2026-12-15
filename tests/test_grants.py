"""Rules for things a call uses with an access level: search indices, Compute endpoints and
functions."""

import pytest
from pydantic import ValidationError

from globus_aps_mcp_warden import Denied, Grant, ToolCall, Warden, WardenConfig

I1 = "11111111-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
I2 = "22222222-bbbb-bbbb-bbbb-bbbbbbbbbbbb"


def warden(*rules, **config) -> Warden:
    return Warden(WardenConfig.model_validate({"resources": list(rules), **config}))


def using(*uses: Grant) -> ToolCall:
    return ToolCall(tool="svc.search", access="read", arguments={}, grants=uses)


async def ok():
    return "done"


async def attempt(w: Warden, *uses: Grant) -> str | Denied:
    try:
        return await w.run(using(*uses), ok)
    except Denied as denied:
        return denied


def r(index=I1) -> Grant:
    return Grant("index", index, "read")


def w(index=I1) -> Grant:
    return Grant("index", index, "write")


@pytest.mark.anyio
async def test_access_is_explicit_per_index():
    wd = warden({"index": I1, "access": ["read"]}, {"index": I2, "access": ["write"]})
    assert await attempt(wd, r(I1), w(I2)) == "done"
    for use in (w(I1), r(I2)):  # write does not imply read, and read does not imply write
        denied = await attempt(wd, use)
        assert isinstance(denied, Denied)
        assert denied.rule is not None and denied.rule.endswith(f".{use.access}")


@pytest.mark.anyio
async def test_admin_is_its_own_access():
    admin = Grant("index", I1, "admin")
    wd = warden({"index": I1, "access": ["read", "write"]})
    denied = await attempt(wd, admin)
    assert isinstance(denied, Denied) and denied.rule is not None
    assert denied.rule.endswith(".admin")
    assert await attempt(warden({"index": I1, "access": ["admin"]}), admin) == "done"
    assert isinstance(await attempt(warden({"index": I1, "access": ["admin"]}), r()), Denied)


@pytest.mark.anyio
async def test_an_unlisted_index_is_refused():
    denied = await attempt(warden({"index": I1, "access": ["read"]}), r(I2))
    assert isinstance(denied, Denied) and denied.rule == "resources (index not listed)"
    assert I2 in str(denied)


@pytest.mark.anyio
async def test_ids_match_regardless_of_case():
    assert await attempt(warden({"index": I1.upper(), "access": ["read"]}), r(I1)) == "done"


@pytest.mark.anyio
async def test_any_covers_every_index_at_its_access_level():
    wd = warden({"index": "any", "access": ["read"]})
    assert await attempt(wd, r(I1), r(I2)) == "done"
    assert isinstance(await attempt(wd, w(I1)), Denied)


@pytest.mark.anyio
async def test_any_and_a_specific_index_combine():
    wd = warden({"index": "any", "access": ["read"]}, {"index": I1, "access": ["write"]})
    assert await attempt(wd, r(I2), w(I1), r(I1)) == "done"
    assert isinstance(await attempt(wd, w(I2)), Denied)


@pytest.mark.anyio
async def test_every_index_of_a_call_is_checked():
    wd = warden({"index": I1, "access": ["read", "write"]})
    assert isinstance(await attempt(wd, r(I1), w(I2)), Denied)


@pytest.mark.anyio
async def test_other_rule_kinds_leave_indices_closed():
    assert isinstance(await attempt(warden({"flow": "any"}), r()), Denied)
    assert isinstance(await attempt(warden(), r()), Denied)


@pytest.mark.anyio
async def test_unknown_access_is_refused():
    wd = warden({"index": "any", "access": ["read", "write"]})
    assert isinstance(await attempt(wd, Grant("index", I1, "delete")), Denied)


@pytest.mark.anyio
async def test_without_resources_indices_are_not_checked():
    assert await attempt(Warden(WardenConfig()), w()) == "done"


@pytest.mark.parametrize(
    "rules",
    [
        [{"index": "nope", "access": ["read"]}],
        [{"index": I1}],  # grants nothing
        [{"index": I1, "access": []}],
        [{"index": I1, "access": ["delete"]}],
        [{"index": I1, "read": ["/a/"], "access": ["read"]}],
        [{"index": I1, "flow": I2, "access": ["read"]}],
        [{"collection": "c", "access": ["read"]}],
        [{"flow": I1, "access": ["read"]}],
        [{"index": I1, "access": ["read"]}, {"index": I1.upper(), "access": ["write"]}],
        [{"index": "any", "access": ["read"]}, {"index": "ANY", "access": ["write"]}],
    ],
)
def test_bad_index_rules_fail_at_load(rules):
    with pytest.raises(ValidationError):
        WardenConfig.model_validate({"resources": rules})


# -- Compute endpoints and functions ----------------------------------------------------

E1 = "eeeeeeee-1111-1111-1111-111111111111"
E2 = "eeeeeeee-2222-2222-2222-222222222222"
FN = "ffffffff-1111-1111-1111-111111111111"


def e(access: str, id: str = E1) -> Grant:
    return Grant("compute_endpoint", id, access)


def fn(access: str, id: str = FN) -> Grant:
    return Grant("function", id, access)


@pytest.mark.anyio
async def test_a_task_needs_both_its_endpoint_and_its_function_allowed():
    wd = warden({"compute_endpoint": E1, "access": ["run"]}, {"function": FN, "access": ["run"]})
    assert await attempt(wd, e("run"), fn("run")) == "done"
    for use in (
        (e("run", E2), fn("run")),
        (e("run"), fn("run", "ffffffff-2222-2222-2222-222222222222")),
    ):
        denied = await attempt(wd, *use)
        assert isinstance(denied, Denied)
        assert denied.rule in (
            "resources (compute_endpoint not listed)",
            "resources (function not listed)",
        )


@pytest.mark.anyio
async def test_running_and_managing_are_separate():
    wd = warden({"compute_endpoint": E1, "access": ["run"]})
    assert isinstance(await attempt(wd, e("manage")), Denied)
    wd = warden({"compute_endpoint": E1, "access": ["manage"]})
    assert isinstance(await attempt(wd, e("run")), Denied)


@pytest.mark.anyio
async def test_a_rule_of_one_kind_does_not_cover_another():
    wd = warden({"compute_endpoint": "any", "access": ["run", "manage"]})
    assert await attempt(wd, e("run", E2), e("manage")) == "done"
    assert isinstance(await attempt(wd, fn("run")), Denied)  # functions still closed
    assert isinstance(await attempt(wd, r()), Denied)  # and so are indices


@pytest.mark.anyio
async def test_registering_something_new_needs_manage_on_any():
    new_fn = fn("manage", "<new function>")
    assert isinstance(await attempt(warden({"function": FN, "access": ["manage"]}), new_fn), Denied)
    assert isinstance(await attempt(warden({"function": "any", "access": ["run"]}), new_fn), Denied)
    assert await attempt(warden({"function": "any", "access": ["manage"]}), new_fn) == "done"


@pytest.mark.anyio
async def test_unknown_kinds_and_levels_are_refused():
    wd = warden({"function": "any", "access": ["run", "manage"]})
    assert isinstance(await attempt(wd, Grant("function", FN, "read")), Denied)
    assert isinstance(await attempt(wd, Grant("bucket", "b", "run")), Denied)


@pytest.mark.parametrize(
    "rules",
    [
        [{"compute_endpoint": E1, "access": ["read"]}],  # index levels on an endpoint
        [{"function": FN, "access": ["admin"]}],
        [{"index": I1, "access": ["run"]}],
        [{"compute_endpoint": "nope", "access": ["run"]}],
        [{"compute_endpoint": E1}],
        [{"function": FN, "read": ["/a/"], "access": ["run"]}],
        [{"function": FN, "index": I1, "access": ["run"]}],
        [{"function": FN, "access": ["run"]}, {"function": FN.upper(), "access": ["manage"]}],
    ],
)
def test_bad_rules_fail_at_load(rules):
    with pytest.raises(ValidationError):
        WardenConfig.model_validate({"resources": rules})


G1 = "99999999-1111-1111-1111-111111111111"


def g(access: str, id: str = G1) -> Grant:
    return Grant("group", id, access)


@pytest.mark.anyio
async def test_group_access_levels_are_separate():
    wd = warden({"group": G1, "access": ["members"]})
    assert await attempt(wd, g("members")) == "done"
    for level in ("read", "manage"):
        assert isinstance(await attempt(wd, g(level)), Denied)
    assert isinstance(
        await attempt(wd, g("members", "99999999-2222-2222-2222-222222222222")), Denied
    )


@pytest.mark.anyio
async def test_creating_a_group_needs_manage_on_any():
    new = g("manage", "<new group>")
    assert isinstance(await attempt(warden({"group": G1, "access": ["manage"]}), new), Denied)
    assert await attempt(warden({"group": "any", "access": ["manage"]}), new) == "done"


@pytest.mark.parametrize(
    "rule",
    [
        {"group": G1, "access": ["run"]},
        {"group": G1, "access": ["write"]},
        {"group": G1},
        {"group": "nope", "access": ["read"]},
    ],
)
def test_bad_group_rules_fail_at_load(rule):
    with pytest.raises(ValidationError):
        WardenConfig.model_validate({"resources": [rule]})


HOST = "abc123.data.globus.org"


@pytest.mark.anyio
async def test_a_gcs_host_is_matched_exactly_ignoring_case():
    wd = warden({"gcs_endpoint": HOST.upper(), "access": ["read"]})
    assert await attempt(wd, Grant("gcs_endpoint", HOST, "read")) == "done"
    for other in ("evil.example.com", f"https://{HOST}", f"{HOST}/x", f"x.{HOST}"):
        assert isinstance(await attempt(wd, Grant("gcs_endpoint", other, "read")), Denied), other
    assert isinstance(await attempt(wd, Grant("gcs_endpoint", HOST, "manage")), Denied)


@pytest.mark.parametrize(
    "rule",
    [
        {"gcs_endpoint": f"https://{HOST}", "access": ["read"]},
        {"gcs_endpoint": f"{HOST}/path", "access": ["read"]},
        {"gcs_endpoint": f"{HOST}:443", "access": ["read"]},
        {"gcs_endpoint": "", "access": ["read"]},
        {"gcs_endpoint": HOST, "access": ["run"]},
        {"gcs_endpoint": HOST},
    ],
)
def test_bad_gcs_rules_fail_at_load(rule):
    with pytest.raises(ValidationError):
        WardenConfig.model_validate({"resources": [rule]})
