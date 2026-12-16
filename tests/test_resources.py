"""Path rules: which parent directories a call may read and write, per collection."""

import pytest
from pydantic import ValidationError

from globus_aps_mcp_warden import Denied, Resource, ToolCall, Warden, WardenConfig
from globus_aps_mcp_warden.paths import segments, within

C1 = "11111111-1111-1111-1111-111111111111"
C2 = "22222222-2222-2222-2222-222222222222"
RULES = [
    {"collection": C1, "read": ["/projects/a/", "/shared"], "write": ["/scratch/agent/"]},
    {"collection": C2, "write": ["/incoming/"]},
]


def warden(**config) -> Warden:
    return Warden(WardenConfig.model_validate(config))


def touching(*resources: Resource, access="write") -> ToolCall:
    return ToolCall(tool="svc.move", access=access, arguments={}, resources=resources)


async def ok():
    return "done"


async def attempt(w: Warden, *resources: Resource) -> str | Denied:
    try:
        return await w.run(touching(*resources), ok)
    except Denied as denied:
        return denied


def read(path, collection=C1, **kw) -> Resource:
    return Resource(collection, path, "read", **kw)


def write(path, collection=C1, **kw) -> Resource:
    return Resource(collection, path, "write", **kw)


# -- matching ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("/", ()),
        ("/a/b/", ("a", "b")),
        ("//a///b/./c", ("a", "b", "c")),
        ("/~/data", ("~", "data")),
        ("a/b", None),  # relative: depends on a default directory the warden can't see
        ("", None),
        ("/a/../b", None),  # never resolved, only refused
        ("/a\x00b", None),
        (None, None),
        (5, None),
    ],
)
def test_segments(path, expected):
    assert segments(path) == expected


def test_within_compares_whole_segments():
    assert within(("data", "x"), ("data",)) and within(("data",), ("data",))
    assert not within(("data2",), ("data",)) and not within((), ("data",))
    assert within(("anything",), ())  # a root prefix covers the whole collection
    assert not within(("Data",), ("data",))  # case-sensitive


# -- enforcement -------------------------------------------------------------------------


@pytest.mark.anyio
async def test_reads_and_writes_inside_their_directories_run():
    w = warden(resources=RULES)
    assert await attempt(w, read("/projects/a/x/y.csv"), read("/shared"), write("/scratch/agent/o"))


@pytest.mark.anyio
@pytest.mark.parametrize(
    "resource",
    [
        read("/projects/b/x"),  # a sibling directory
        read("/projects/ab"),  # shares a string prefix, not a directory
        read("/scratch/agent/x"),  # write access does not imply read
        write("/projects/a/x"),  # read access does not imply write
        write("/scratch/agent2/x"),
        read("/projects/a/../b"),
        read("projects/a/x"),
        read("/projects/a/x", literal=False),
        read("/projects/a/x", collection=C2),  # a different collection with its own rules
        read("/x", collection="33333333-3333-3333-3333-333333333333"),  # not listed at all
        Resource(C1, "/projects/a/x", "delete"),  # only read and write exist
    ],
)
async def test_everything_else_is_refused(resource):
    denied = await attempt(warden(resources=RULES), resource)
    assert isinstance(denied, Denied) and denied.kind == "denied" and denied.rule
    assert "retry" in str(denied)


@pytest.mark.anyio
async def test_the_refusal_says_what_is_allowed():
    denied = await attempt(warden(resources=RULES), write("/etc/passwd"))
    assert isinstance(denied, Denied) and denied.rule == "resources[0].write"
    assert "/scratch/agent/" in str(denied) and "/projects/a/" not in str(denied)
    nothing = await attempt(warden(resources=RULES), read("/x", collection=C2))
    assert isinstance(nothing, Denied) and "nowhere" in str(nothing)


@pytest.mark.anyio
async def test_every_resource_of_a_call_must_pass():
    w = warden(resources=RULES)
    assert await attempt(w, read("/shared/a"), write("/incoming/b", collection=C2)) == "done"
    assert isinstance(
        await attempt(w, read("/shared/a"), write("/elsewhere", collection=C2)), Denied
    )


@pytest.mark.anyio
async def test_collections_match_ignoring_case():
    w = warden(resources=[{"collection": C1.upper(), "read": ["/a"]}])
    assert await attempt(w, read("/a/x", collection=C1)) == "done"


@pytest.mark.anyio
async def test_without_resources_nothing_is_checked():
    for w in (Warden(), warden(max_access="destructive")):
        assert await attempt(w, write("/anywhere", collection="whatever"), read("../x")) == "done"


@pytest.mark.anyio
async def test_calls_that_touch_no_paths_are_unaffected():
    w = warden(resources=[])
    assert await w.run(touching(), ok) == "done"
    assert isinstance(await attempt(w, read("/x")), Denied)  # [] permits no collection at all


@pytest.mark.anyio
async def test_a_path_refusal_uses_no_rate_limit_budget():
    w = warden(resources=RULES, rate_limits=[{"tools": ["*"], "limit": 1, "per": 60}])
    assert isinstance(await attempt(w, read("/nope")), Denied)
    assert await attempt(w, read("/shared")) == "done"  # the budget was still whole


def test_resource_rules_activate_the_warden_and_are_mentioned_to_the_model():
    w = warden(resources=RULES)
    assert w.active and "directories" in w.notice() and "/projects" not in w.notice()
    assert not w.hides_tools  # paths depend on arguments, so tools stay visible


# -- config ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "rules",
    [
        [{"collection": C1, "read": ["data/"]}],  # relative
        [{"collection": C1, "write": ["/a/../b"]}],
        [{"collection": C1}],  # grants nothing
        [{"collection": "", "read": ["/a"]}],
        [
            {"collection": C1, "read": ["/a"]},
            {"collection": C1.upper(), "write": ["/b"]},
        ],  # duplicate
        [{"collection": C1, "read": ["/a"], "delete": ["/a"]}],  # unknown key
        [{"compute_endpoint": C1}],  # a kind that does not exist yet fails loudly
        [{"read": ["/a"]}],  # says what it covers: nothing
    ],
)
def test_bad_resource_rules_fail_when_loaded(rules):
    with pytest.raises(ValidationError):
        WardenConfig.model_validate({"resources": rules})


def test_a_resource_rule_may_have_a_name_that_changes_nothing():
    named = [{"name": "Tutorial 1", **RULES[0]}, RULES[1]]
    assert warden(resources=named).config.resources[0].name == "Tutorial 1"
    assert warden(resources=RULES).config.resources[0].name is None
