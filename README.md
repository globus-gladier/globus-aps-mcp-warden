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

### Basic config

A basic config looks like this: 

```yaml
max_access: write            # At most, include tools that can change data.

rate_limits:                 # Only allow 120 Globus API calls per-60 seconds max
  - tools: ["*"]
    limit: 120
    per: 60                  # seconds

audit:                       # omit for no audit trail
  file: warden.audit.jsonl   # JSON lines; stderr if omitted
```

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
  * `flow` -- a flow id that may be run, or `any`
  * `compute_endpoint` and `function` -- a Compute endpoint or function id, or `any`
    * `access: [run, manage]`. A task needs both its endpoint and its function allowed.
    * Registering a new function needs `any` with `manage`
  * `group` -- a Globus group id, or `any`, with `access: [read, members, manage]`. 
    * `members` is changing membership
    * `manage` is changing or deleting the group.
    * Creating a group needs `any` with `manage`
  * `gcs_endpoint` -- the hostname of a Globus Connect Server install (no `https://`), or `any`, with `access: [read, manage]`. The server sends its token to that host, so an unlisted host is refused
  * `index` -- a search index id, or `any`, with `access: [read, write, admin]`.
    * `admin` controls creation/deletion/other-admin-stuff
* `audit` Path to audit logs (JSON lines).


Precedence of the above applied as follows: `max_access`, `deny`, `allow`, `resources`, rate limits, approval. 

### Path rules (`resources`)

```yaml
resources:
  - name: Project data  # providing name is Optional, for readability only.
    collection: "6c54cade-bde5-45c1-bdea-f4bd71dba2cc"
    read:  ["/projects/a/", "/shared/"]
    write: ["/scratch/agent/"]
```

A `resources` block significantly limits what payloads can be sent to the MCP Server (No resource block
allows any paylods to any available tools)

Every resource rule (of any kind) may have a `name`. It is only a label for readers and reports and
is never matched against anything.

Adding the Collection above will only allow operations made to that collection with the specified paths,
and reject all other calls. For example, submitting a transfer to a different collection will result in
an MCP error. 


## Limits to know about

- Rate limits and approvals are per process; nothing is persisted.
- Audit files are not fsynced or tamper-evident, and records have no `principal` yet.
- Approval needs a client with a back channel. Others fail closed.
- Only input for  paths, flow ids and search indices can be constrained.
- The extension id (`EXTENSION_ID`) is a placeholder; set a reverse-DNS id you own before publishing.

## Develop

```
uv sync
uv run pytest
uv run ruff check . && uv run mypy src
```
