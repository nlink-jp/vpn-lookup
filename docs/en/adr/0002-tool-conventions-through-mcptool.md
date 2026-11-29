# ADR-0002: Take the tool conventions from nlink-jp/mcptool

| Item | Value |
|-------|-----|
| Status | **Accepted** (2026-11-29) |
| Date | 2026-11-29 |
| Binds | vpn-lookup |
| Decision makers | nlink-jp maintainers |
| Triggered by | Organization ADR-031 (the MCP tool conventions live in one module, and servers stop copying them). Issue nlink-jp/vpn-lookup#2 |

## Context

ADR-0001 moved the protocol layer onto nlink-jp/mcp. The conventions above it were still copied into this repository:
- the shell in `internal/mcp/server.go` (`toolResult`, `contentItem`, `textResult`, the dispatch) and `errorResult`, `jsonResult`
- `decodeArgs`, `jsonNames`
- the serving hook (`notifyContext`)
- the three probes and the client-over-pipe tests

vpn-lookup is a lookup with structured errors (`{code, message}`): family B of mcptool's migration policy, whose reference implementation is shodan-lookup (its ADR-0002). It follows cert-lookup's ADR-0002, which has the same shape.

## Decision

Follow mcptool's migration policy (`docs/en/migration.md`, through v0.1.5). The items that apply here:

1. **Registering the tools (policy §2.1)**:
   - `check_ip` is registered with `mcptool.Add` and its argument struct.
   - `get_usage` and `cache_status` are registered with `AddNoArgs`. Their schemas have an empty `properties: {}`, which stays.
   - The schemas and the structs had the same set of names (registration checks it).
2. **Handlers and errors (policy §2.2)**: argument errors move from today's `invalid_input` to mcptool's two codes (the user's decision, 2026-11-28).

| Failure | Code today | Code from now | details |
|---|---|---|---|
| `ips` left out, or `null` | `invalid_input` | `missing_argument` (mcptool) | `argument: "ips"` |
| `ips` empty, an address that cannot be sent (not public, malformed, a hostname), too many | `invalid_input` | `invalid_arguments` | `argument: "ips"` |
| An unknown name, a wrong type | `invalid_input` | `invalid_arguments` (mcptool) | `argument: <name>` |
| No source has a key | `no_api_key` | `no_api_key` (unchanged) | — |
| The result cannot be encoded | `internal_error` | `internal_error` (mcptool; the code is unchanged, the message is mcptool's `the result could not be encoded`) | — |

   - Messages stay as they are, `ipaddr.ParseBatch`'s included. A call without `ips` is refused by mcptool, so its message changes from `provide 'ips' …` to mcptool's `missing required argument "ips"` (an empty `ips` keeps today's message).
   - The response ceiling (128 KB) measures the form sent (one line, HTML characters kept, as mcptool writes a value), escaped once more as it travels inside the JSON-RPC response (`onLine`). The very text measured is returned with `mcptool.Text`.
3. **Serving (policy §2.3)**: `runMCP` builds the server with `mcp.New(opts)` and runs it with `serve.Run`. `mcp.Serve` and `notifyContext` go. The signal test uses the `serve.NotifyContext` hook, and the streams are passed in `serve.Options`. mcptool's default options (`Workers` 1, `QueueDepth` 256) are the values used until now (ADR-0001 decision 2). The log still goes to `Options.Log` (the `mcp` subcommand's stderr), Warn and above. A cancelled `check_ip` still runs to its end and its answer is dropped, as in ADR-0001 decision 5 (the engine takes no ctx).
4. **Tests (policy §5)**:
   - The tool tests sit on `tooltest`. The tests written as request lines stay, on a shim (`serveWith`) that turns each line into a call on a `tooltest` client.
   - One `tooltest.ProbeMatrix` and one `tooltest.SchemaContract` (no tool returns a path).
   - Messages are compared whole, and `ipaddr.ParseBatch`'s against `ParseBatch`'s own error.
   - Before and after are compared with `mcpsnap` (before: v0.2.0, with the keys unset; every call it sends is refused while the arguments are read, so neither service is asked anything).
5. **Dependency**: add `github.com/nlink-jp/mcptool` v0.1.5 (floor v0.1.1; ADR-031 §3). `github.com/nlink-jp/mcp` becomes v0.4.0 (mcptool requires it).
6. **Version**: a minor bump (v0.3.0).

## What changes outside (from mcptool's detailed design §5.1)

- A value's JSON is one line (`cache_status` loses its indentation). The values are the same.
- `<`, `>` and `&` arrive as they are, not as `\u003c`, `\u003e`, `\u0026`. The values are the same. Concretely:
  - result values: the third-party text in the per-source evidence (provider, operator and company names and the like); each source's `error` text (the other side's error body, and the decoder's message when a 200 carries a body that is not JSON — `invalid character '<' …` for an HTML page); proxycheck.io's warning text in `warnings`; a quota error's text and the `cache_dir` path in `cache_status`.
  - error texts: `ipaddr.ParseBatch`'s messages, which quote the caller's address, and the config path in the `no_api_key` message.
- The ceiling measures the form sent. Until now `&` inside the text was sent as `\u0026` too, so `json.Marshal`'s length was the length sent. From now on `&` goes as one character, so a result with many `&` no longer drops addresses it used to.
- Argument errors take the codes in the table above, with the name in `details.argument`. An unknown name or a wrong type reads `unknown argument "…"` or `argument "…" must be …`.
- In a call with several errors, the one reported first may change (unknown, then required, then type).
- The recovery table in the manual (`usage.md`) is rewritten with the codes above.

These changes go in one commit. Each comes from replacing the shell with mcptool, and none can be had apart from the others.

## Defects found (closed by the migration)

- The argument-name check (`jsonNames`) did not walk embedded structs. Today's argument struct embeds nothing, so it never showed. mcptool's registration lifts embedded fields and checks them.

## Consequences

- `internal/mcp` keeps only the tools, the schemas, the list of codes and the response ceiling.
- A defect in the conventions is fixed once in mcptool and arrives here when the floor is raised.

## Alternatives considered

| Option | Why not |
|---|---|
| Keep the shell and call mcptool inside it | The copy stays, and ADR-031 §6's check (no `ToolServer` built outside mcptool) fails |
| Keep measuring the ceiling as `json.Marshal`'s length | mcptool sends HTML characters unescaped, so that would measure a length other than the one sent |

## References

- Organization ADR-031, ADR-030, ADR-021 §4
- nlink-jp/mcptool v0.1.5: `docs/en/migration.md`, `docs/en/design.md` §5.1
- ADR-0001, shodan-lookup's and cert-lookup's ADR-0002
- Issue nlink-jp/vpn-lookup#2
