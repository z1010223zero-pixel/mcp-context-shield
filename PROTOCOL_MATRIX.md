# Protocol Compatibility Matrix (v0.1)

Pinned dependency: `io.modelcontextprotocol.sdk:mcp-bom:2.2.1` (Java 21).

## Core Invariant
- **Same-version in/out**: Classic (`2025-11-25`) stays Classic; Modern (`2026-07-28`) stays Modern. The proxy performs **zero cross-version translation**.

## Verification Matrix

| Scenario | Protocol Line | Expected Proxy Behavior | Mock / Unit Test | Real Subprocess (Raw JSON-RPC) | Official MCP Java SDK 2.2.1 Client | External Interactive Client (OpenCode / Claude Code) |
| --- | --- | --- | --- | --- | --- | --- |
| `initialize` handshake | Classic (`2025-11-25`) | Verbatim passthrough (egress redacted in strict mode); records negotiated version | PASS (`ProtocolAndSecurityTest`) | PASS (`StdioSubprocessIntegrationTest`) | PASS (`OfficialSdkClientE2eTest`) | Pending local receipt |
| `server/discover` & per-request version | Modern (`2026-07-28`) | Verbatim passthrough (egress redacted in strict mode); no `initialize` injected | PASS (`ProtocolAndSecurityTest`) | PASS (`StdioSubprocessIntegrationTest`) | N/A (Classic SDK transport tested) | Pending local receipt |
| Direct `tools/call` without prior `tools/list` | Modern (`2026-07-28`) | Tool declaration unobserved -> **never compress** | PASS (`ProtocolAndSecurityTest`) | PASS (`StdioSubprocessIntegrationTest`) | N/A | Pending local receipt |
| Bidirectional same-ID requests (Client `id:1` + Server `id:1`) | Classic (`2025-11-25`) | Bounded `clientPending` (`max=256`); server-initiated requests forwarded without touching `clientPending` or storing unbounded server state; zero cross-talk | PASS (`ProtocolAndSecurityTest`) | N/A | N/A | Pending local receipt |
| Concurrent out-of-order `tools/call` responses | Classic & Modern | Routed by exact JSON-RPC ID | PASS (`ProtocolAndSecurityTest`) | N/A | N/A | Pending local receipt |
| `notifications/cancelled` & server notifications | Classic & Modern | Verbatim passthrough (egress redacted in strict mode) | PASS (`ProtocolAndSecurityTest`) | N/A | N/A | Pending local receipt |
| `notifications/tools/list_changed` catalog invalidation | Classic & Modern | Increments catalog generation, clears stale contracts, ignores stale in-flight `tools/list`, requires full paginated refresh before compressing | PASS (`ProtocolAndSecurityTest`) | N/A | N/A | Pending local receipt |
| Multi-page `tools/list` (`nextCursor`) + virtual tool collision | Classic & Modern | Virtual tools injected only on final page; auto-renames prefix on collision; full catalog redacted in strict mode | PASS (`ProtocolAndSecurityTest`) | PASS (`StdioSubprocessIntegrationTest`) | Single-page, no collision only (`OfficialSdkClientE2eTest`) | Pending local receipt |
| `tools/call` compression + `shield_read_chunk` / `shield_search_output` | Classic & Modern | Redact -> store -> compress with exact `L<n>:` anchors -> verify via virtual tools | PASS (`ProtocolAndSecurityTest`) | PASS (`StdioSubprocessIntegrationTest`) | PASS (`OfficialSdkClientE2eTest`) | Pending local receipt |
| Non-completed Modern result (`status: input_required`) | Modern (`2026-07-28`) | Never compressed; passed through (egress redacted in strict mode) | PASS (`ProtocolAndSecurityTest`) | PASS (`StdioSubprocessIntegrationTest`) | N/A | Pending local receipt |
| `outputSchema` / `structuredContent` / `isError` / extra text or result metadata | Classic & Modern | Never compressed; fail-closed error (`-32010`) if `failClosedOnUnsupportedContent=true` | PASS (`ProtocolAndSecurityTest`) | N/A | N/A | Pending local receipt |
| Dirty non-JSON stdout lines & multi-line upstream `stderr` | Both | Non-JSON stdout ignored safely; stateful cross-line `stderr` redaction before forwarding | PASS (`ProtocolAndSecurityTest`) | PASS (`StdioSubprocessIntegrationTest`) | PASS (`OfficialSdkClientE2eTest`) | Pending local receipt |
| Upstream crash mid-request & stubborn EOF/SIGTERM hang | Both | Emits explicit `-32099` error for pending calls (no auto-retry); bounded shutdown via `destroy()` / `destroyForcibly()` | N/A | PASS (`StdioSubprocessIntegrationTest`) | N/A | Pending local receipt |
