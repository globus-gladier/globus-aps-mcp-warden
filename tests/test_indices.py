"""Index rules: which search indices a call may read or write."""

import pytest
from pydantic import ValidationError

from globus_aps_mcp_warden import Denied, IndexUse, ToolCall, Warden, WardenConfig

I1 = "11111111-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
I2 = "22222222-bbbb-bbbb-bbbb-bbbbbbbbbbbb"


def warden(*rules, **config) -> Warden:
    return Warden(WardenConfig.model_validate({"resources": list(rules), **config}))


def using(*uses: IndexUse) -> ToolCall:
    return ToolCall(tool="svc.search", access="read", arguments={}, indices=uses)


async def ok():
    return "done"


async def attempt(w: Warden, *uses: IndexUse) -> str | Denied:
    try:
        return await w.run(using(*uses), ok)
    except Denied as denied:
        return denied


def r(index=I1) -> IndexUse:
    return IndexUse(index, "read")


def w(index=I1) -> IndexUse:
    return IndexUse(index, "write")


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
    admin = IndexUse(I1, "admin")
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
    assert isinstance(await attempt(wd, IndexUse(I1, "delete")), Denied)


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
