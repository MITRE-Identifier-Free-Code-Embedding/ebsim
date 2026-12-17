# EBSim MCP Server

BSimEmbedding embeds a standards-compliant [Model Context Protocol](https://modelcontextprotocol.io)
server inside the running Ghidra process. It exposes a small set of read-only `ebsim_*` tools over
plain HTTP using the official MCP Java SDK, so any MCP-capable client or peer plugin (for example
BUSTA) can query an EBSim embedding database without going through the Ghidra GUI or headless
scripting.

The server is **loopback-only by default** and refuses to bind to a non-loopback host until token
authentication exists (it does not yet — see [Security](#security)). It is off by nothing more than
Ghidra's own process lifetime: it starts when the `EmbeddingBSimPlugin` initializes and stops when
Ghidra shuts down.

## Endpoints

The server hosts two MCP transports side by side on the same Jetty listener:

```text
POST/GET http://127.0.0.1:8091/mcp     streamable HTTP (recommended)
GET      http://127.0.0.1:8091/sse     legacy HTTP+SSE event stream
POST     http://127.0.0.1:8091/message legacy HTTP+SSE message endpoint
```

`127.0.0.1:8091` is the default host and port (see [Configuration](#configuration)); the actual
bound host/port/URLs for a running instance are always available from the
[discovery contract](#discovery-contract-ebsim-mcpjson) rather than assumed.

An `Origin`-validation filter runs in front of every path (see [Security](#security)).

## Configuration

Runtime settings live in a global Java properties file, `ebsim-mcp.properties`, under Ghidra's
user-settings directory (the same directory Ghidra keeps other user-level preferences in, resolved
at runtime via `Application.getUserSettingsDirectory()`). This file is the single source of truth
for the server's active configuration at Ghidra startup.

| Property key                  | Default     | Meaning                                             |
|--------------------------------|-------------|------------------------------------------------------|
| `ebsim.mcp.server.host`        | `127.0.0.1` | Host the embedded server binds to                    |
| `ebsim.mcp.server.port`        | `8091`      | Port the embedded server binds to                    |
| `ebsim.mcp.server.enabled`     | `true`      | Whether the embedded server starts at all            |
| `ebsim.mcp.server.readOnly`    | `false`     | Restrict the server to tools that declare themselves read-only |

The same four settings are also editable from a Ghidra Tool Options page, under the **EBSim MCP**
category (`Edit -> Tool Options... -> EBSim MCP`), with fields `Host`, `Port`, `Enabled`, and
`Read Only`. Editing them there saves back to the global `ebsim-mcp.properties` file and applies the
new configuration to the running server immediately (restarting it if it was already running and a
setting actually changed). Because the properties file is the source of truth at startup, an external
edit to the file, or a second Ghidra tool, is never shadowed by another tool's previously saved
option values.

Missing or unreadable properties fall back silently to the defaults above; an unparsable
`ebsim.mcp.server.port` value also falls back to the default port rather than failing to start.

Pass the GUI database directory as `db`. The MCP tools read the engine configuration saved
with that database. Tools that need embeddings reuse a verified running built-in engine or start
one from local files, including the cache. MCP never downloads engine or model files. If files
are missing, use **BSim → Embedding → Configure Database...** to approve the download. See the
[GUI walkthrough](GUI_WALKTHROUGH.md#3-set-up-an-embedding-database).

## Discovery contract (`ebsim-mcp.json`)

Because the configured port can change, and because a second Ghidra instance cannot bind the same
fixed port, peers should not hard-code `127.0.0.1:8091`. Instead, the running server advertises
itself with a small JSON file written to Ghidra's user-settings directory, next to
`ebsim-mcp.properties`:

```text
<user-settings-dir>/ebsim-mcp.json
```

### Write / overwrite / delete semantics

- **Written on successful bind.** After Jetty binds and both MCP transports are wired up, the
  server writes the file describing the endpoint it just bound. The write is atomic: content is
  written to a `.tmp` sibling file first, then moved into place with `ATOMIC_MOVE` +
  `REPLACE_EXISTING`, so a reader never observes a partially-written file.
- **File permissions** are set to owner-only (`rw-------`, POSIX mode `0600`) on filesystems that
  support POSIX permissions; this is best-effort and silently skipped on filesystems that don't
  (for example Windows).
- **Stale overwrite.** Any existing file at this path — including one left over from a previous,
  uncleanly-terminated Ghidra process — is unconditionally replaced by the new write. There is no
  merge or conflict check; the newest successful bind always wins.
- **Deleted on clean shutdown.** When the server is stopped in-process (Ghidra shutting down
  normally, or the Tool Options page disabling/changing the server), the file is deleted as part of
  stopping. Deletion is best-effort (`Files.deleteIfExists`, failures ignored).
- **Can go stale.** If Ghidra is killed without running its shutdown hook, the file can be left
  behind describing a server that is no longer running. Readers must check for this — see the
  recipe below.

### JSON shape

```json
{
  "schemaVersion": 1,
  "host": "127.0.0.1",
  "port": 8091,
  "transport": "streamable-http",
  "url": "http://127.0.0.1:8091/mcp",
  "sseUrl": "http://127.0.0.1:8091/sse",
  "pid": 54321,
  "startedAt": "2026-08-17T18:03:11.123456789Z",
  "ebsimVersion": "12.1"
}
```

| Field           | Type    | Meaning                                                                 |
|-----------------|---------|--------------------------------------------------------------------------|
| `schemaVersion` | integer | Discovery-file schema version. Currently always `1`.                     |
| `host`          | string  | Host the server actually bound to (from `ebsim.mcp.server.host`).        |
| `port`          | integer | Port the server actually bound to (the real bound port, e.g. after ephemeral-port binding in tests, not necessarily the configured one). |
| `transport`     | string  | Primary transport identifier. Currently always `"streamable-http"`.      |
| `url`           | string  | Full streamable-HTTP MCP endpoint URL, e.g. `http://127.0.0.1:8091/mcp`. |
| `sseUrl`        | string  | Full legacy SSE endpoint URL, e.g. `http://127.0.0.1:8091/sse`.          |
| `pid`           | integer | OS process id of the Ghidra JVM hosting the server (`ProcessHandle.current().pid()`). |
| `startedAt`     | string  | UTC ISO-8601 instant (`Instant.now().toString()`) when the file was written. |
| `ebsimVersion`  | string  | The running Ghidra application version (`Application.getApplicationVersion()`) — this is the host Ghidra version, not a separate BSimEmbedding extension version number. |

### How a peer discovers EBSim

1. Read `<user-settings-dir>/ebsim-mcp.json`. If it does not exist, EBSim's MCP server is disabled
   or not running yet.
2. Parse the JSON and check `schemaVersion == 1`. Reject/ignore file shapes with a schema version
   your client doesn't understand.
3. Check liveness before trusting the file: the file's `pid` might belong to a Ghidra process that
   already exited without cleaning up. Confirm the process is still alive (equivalent to
   `EbsimMcpPortFile.isStale(...)`'s own check: the file is stale if no live process exists for
   `pid`) before connecting.
4. Connect to `url` using the streamable-HTTP MCP transport (preferred). Only fall back to `sseUrl`
   (SSE stream) plus the `/message` POST endpoint if your MCP client only supports the legacy
   transport.
5. If `host` is not a loopback address, expect that a token is required to connect (see
   [Security](#security)); as of this writing binding to a non-loopback host is refused entirely, so
   `host` should always be a loopback address in practice.

## Available tools

All four current tools are read-only (`isReadOnly()` defaults to `true` and none override it), so
enabling `ebsim.mcp.server.readOnly` does not currently hide any of them — it is a forward-looking
gate for mutating tools that will be added in later work. Every tool takes a required `db` argument:
the filesystem path to the embedding database directory.

| Tool                  | Required args        | Key optional args                                                                 | Notes |
|------------------------|-----------------------|-------------------------------------------------------------------------------------|-------|
| `ebsim_db_status`      | `db`                  | —                                                                                     | Reports the configured database's metadata and data-source summary. |
| `ebsim_search`         | `db`                  | `scope` (`all`/`address`/`name`), `address`, `function`, `top_n`, `match_scope`, `min_match_tokens`, `match_filter` | Searches for functions similar to one or more functions in the active program. Requires an open current program. |
| `ebsim_reverse_search` | `db`, `stable_id`     | `top_n`, `match_scope`, `min_match_tokens`, `match_filter`                          | Searches from an already-stored function by stable id. The active program is only used to resolve program-relative match scopes (e.g. `non_current`); it is not required. |
| `ebsim_plan_renames`   | `db`                  | `min_binary_tokens`, `min_source_tokens`, `min_similarity`, `match_filter`, `mutual_top`, `source_mode`, `overwrite_existing_names` | Plans rename suggestions from stored name-authoritative matches without applying them. Requires an open current program. |

The two tools above marked "Requires an open current program" (`ebsim_search`,
`ebsim_plan_renames`) use the same active `Program` the GUI's own search and rename actions use:
`EmbeddingBSimPlugin` tracks the most recently activated program (via Ghidra's standard
`programActivated`/`programDeactivated` plugin lifecycle) and the MCP server reads that live
reference on every tool call. A call to either tool fails with an error only if no program is
currently open/active in Ghidra.

## Security

- **Loopback trust boundary.** The server defaults to binding `127.0.0.1` and refuses to start on a
  non-loopback host unless an authentication token is configured. No token mechanism exists yet, so
  attempting to configure a non-loopback host currently always fails fast at startup rather than
  silently exposing the server.
- **Origin validation.** Every request passes through an `Origin`-checking filter to guard against
  DNS-rebinding attacks from a malicious web page in a browser. Requests with no `Origin` header
  (typical for non-browser MCP clients) are allowed. Requests with an `Origin` header are allowed
  only when it parses as an `http`/`https` URI whose host is exactly `localhost`, `127.0.0.1`, or
  `::1` — an exact host match, not a prefix/substring check, so lookalike hosts such as
  `localhost.attacker.example` are rejected.
- **Discovery file permissions.** `ebsim-mcp.json` is written owner-only (`0600`) where the
  filesystem supports POSIX permissions.
