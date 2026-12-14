# globus-aps-mcp-warden

Policy, rate limiting, approval and audit for MCP tool calls, installed into an MCP server as an
extension. It isn't tightly coupled to any particular MCP server, but it does have defined structures
for Globus resources, for things like Collections.

- **Restrict** tools by access level (`read` < `write` < `destructive`), by name, or with an allowlist.
- **Rate limit** by tool, glob or access level.
- **Ask the user** before chosen calls run, through MCP elicitation.
- **Audit** every call to a JSON-lines file: the decision, then the result, linked by `call_id`.

Requires `mcp>=2.3,<3`.

## Use

```python
from mcp.server.mcpserver import MCPServer
from globus_aps_mcp_warden import AnnotationResolver, Warden, WardenExtension, load_config

warden = Warden(load_config("warden.yaml"))
resolver = AnnotationResolver()  # access level comes from each tool's MCP annotations
mcp = MCPServer("my-server", extensions=[WardenExtension(warden, resolver)])
resolver.bind(mcp)  # extensions are fixed at construction, so bind afterwards
```

Extensions can only be passed to the `MCPServer` constructor. If you only want it when something
is configured, check `warden.active` first.

See [`examples/warden.example.yaml`](examples/warden.example.yaml) for every option.

### Rules

| Key | Meaning |
|---|---|
| `max_access` | Highest access level that may run. |
| `allow` | If present, only matching calls may run. `[]` allows nothing. |
| `deny` | Matching calls never run. Wins over `allow`. |
| `require_approval` | Matching calls need the user's approval first. |
| `rate_limits` | `limit` calls per `per` seconds, shared by everything the rule matches. |
| `resources` | If present, the parent directories each collection may `read` and `write`. |
| `audit` | Where to write records, whether to include arguments, which levels fail closed. |

A rule selects by `access`, `tools` (globs), or both (both must match). Unknown keys and unknown
access levels are errors, so a typo can't silently loosen a policy.

Checks run in this order: `max_access`, `deny`, `allow`, `resources`, rate limits, approval. Limits come before
approval so a model can't flood the user with prompts, and a refused call uses no budget.

### Path rules (`resources`)

```yaml
resources:
  - collection: "6c54cade-bde5-45c1-bdea-f4bd71dba2cc"
    read:  ["/projects/a/", "/shared/"]
    write: ["/scratch/agent/"]
```

A call can report the paths it touches (`ToolCall.resources`: collection, path, `read` or `write`; a
delete is a write). Your resolver says which parameters are paths. The config says where they may
point. With a `resources` section, every path must lie under a directory listed for its collection
and access, and a collection that isn't listed is refused, so list every collection the server may
touch.
Without the section, paths aren't checked at all.

Matching is on whole path segments, and `write` does not imply `read`. A path must be absolute and
contain no `..`, and a path the receiver may expand with wildcards is refused. `/~/` is not
expanded; it matches only a rule that spells it out. Calls that touch no paths are unaffected.

This is a lexical check of what a caller asks for. It does not see symlinks or anything else the
other end resolves. For a hard boundary, also restrict the paths on the collection itself.

### Common setups

```yaml
# Read-only: nothing else to configure.
max_access: read
```
```yaml
# Credentials are already narrowed elsewhere, so allow everything but keep a record.
audit: {file: warden.audit.jsonl}
```
```yaml
# Write only to one scratch area of one collection; read nothing else.
max_access: write
resources:
  - {collection: "<collection id>", write: ["/scratch/agent/"]}
```

An empty or missing config allows every call and installs no interceptor.

### Access levels for unannotated tools

`AnnotationResolver` maps MCP hints to levels: `read_only_hint` is `read`, `destructive_hint=False`
is `write`, `destructive_hint=True` is `destructive`. A tool with no hints is treated as
`destructive`, following the MCP spec's defaults. Change that with `default_access=`.

### Servers whose tool names aren't the whole story

If one tool fronts many operations (a generic "call this method" tool), supply your own `Resolver`:
an async function from `(tool_name, arguments)` to a `ToolCall`. Return `None` only for calls that
cannot execute anything (an unknown tool); otherwise return the most restrictive reading.

### Hiding tools

The extension refuses calls. Keeping a tool out of the model's tool list is the host's choice:
call `warden.visible(tool_id, access)` before registering a tool, and `warden.notice()` for a
sentence about approvals and limits to put in the server's instructions.

## Limits to know about

- Rate limits and approvals are per process; nothing is persisted.
- Audit files are not fsynced or tamper-evident, and records have no `principal` yet.
- Approval needs a client with a back channel. Others fail closed.
- Only path arguments can be constrained so far. Other argument values (for example, an allowlist of collection IDs for tools that touch no path) can't.
- The extension id (`EXTENSION_ID`) is a placeholder; set a reverse-DNS id you own before publishing.

## Develop

```
uv sync
uv run pytest
uv run ruff check . && uv run mypy src
```
