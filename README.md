# globus-aps-mcp-warden

Policy, rate limiting, approval and audit for MCP tool calls, installed into an MCP server as an
extension. It isn't tightly coupled to any particular MCP server, but it does have defined structures
for Globus resources, for things like Collections.

* Restrict by access level -- read/write/destructive
* Add rate limits! 
* Audit logs for all MCP tool usage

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

### Rules

See [`examples/warden.example.yaml`](examples/warden.example.yaml) for how these are configured.

* `max_access` Limit what tools can run
  * Supports read/write/destructive
* `allow` Specify exactly what tools can run
* `deny` Deny specific tools
* `require_approval` Bubble up calls to a user before running
* `rate_limits` Limit cals per seconds
* `resources` Limit payloads. Currently supports
  * `collection`
    * `read` and `write` take a list of paths
  * `flow_id` -- str
* `audit` Path to audit logs. 


Precedence of the above applied as follows: `max_access`, `deny`, `allow`, `resources`, rate limits, approval. 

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
- Only path arguments and flow ids can be constrained so far. Other argument values (for example, an allowlist of collection IDs for tools that touch no path) can't.
- The extension id (`EXTENSION_ID`) is a placeholder; set a reverse-DNS id you own before publishing.

## Develop

```
uv sync
uv run pytest
uv run ruff check . && uv run mypy src
```
