# Protocol Compatibility Matrix (v0.1)

Pinned dependency: `io.modelcontextprotocol.sdk:mcp-bom:2.2.1` (Java 21).

## Core Invariant
- **Same-version in/out**: Classic (`2025-11-25`) stays Classic; Modern (`2026-07-28`) stays Modern. The proxy performs **zero cross-version translation**.

## Verification Matrix

| Scenario | Protocol Line | Expected Proxy Behavior | Mock / Unit Test | Real Subprocess | Real Client (OpenCode / Claude Code) |
| --- | --- | --- | --- | --- | --- |
| `initialize` handshake | Classic (`2025-11-25`) | Verbatim passthrough; records negotiated version | PASS (`ProtocolAndSecurityTest`) | PASS (`StdioSubprocessIntegrationTest`) | Pending local receipt |
| `server/discover` & per-request version | Modern (`2026-07-28`) | Verbatim passthrough; no `initialize` injected | PASS (`ProtocolAndSecurityTest`) | Pending Modern upstream | Pending local receipt |
| Direct `tools/call` without prior `tools/list` | Modern (`2026-07-28`) | Tool declaration unobserved -> **never compress** | PASS (`ProtocolAndSecurityTest`) | N/A | Pending local receipt |
| Bidirectional same-ID requests (Client `id:1` + Server `id:1`) | Classic (`2025-11-25`) | Isolated `clientPending` vs `serverPending` tables; zero cross-talk | PASS (`ProtocolAndSecurityTest`) | N/A | Pending local receipt |
| Concurrent out-of-order `tools/call` responses | Classic & Modern | Routed by exact JSON-RPC ID | PASS (`ProtocolAndSecurityTest`) | N/A | Pending local receipt |
| `notifications/cancelled` & server notifications | Classic & Modern | Verbatim passthrough (egress redacted in strict mode) | PASS (`ProtocolAndSecurityTest`) | N/A | Pending local receipt |
| Multi-page `tools/list` (`nextCursor`) + virtual tool collision | Classic & Modern | Virtual tools injected only on final page; auto-renames prefix on collision | PASS (`ProtocolAndSecurityTest`) | PASS (single page) | Pending local receipt |
| Non-completed Modern result (`status: input_required`) | Modern (`2026-07-28`) | Never compressed; passed through | PASS (`ProtocolAndSecurityTest`) | N/A | Pending local receipt |
| `outputSchema` / `structuredContent` / `isError` / extra text metadata | Classic & Modern | Never compressed; fail-closed error (`-32010`) if `failClosedOnUnsupportedContent=true` | PASS (`ProtocolAndSecurityTest`) | N/A | Pending local receipt |
| Dirty non-JSON stdout lines & upstream `stderr` | Both | Non-JSON stdout ignored safely; `stderr` redacted before forwarding | N/A | PASS (`StdioSubprocessIntegrationTest`) | Pending local receipt |
