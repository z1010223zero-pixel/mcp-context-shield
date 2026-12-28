# Independent Audit & Review Tracker

## Workflow Rules
- **Development (`main`)**: Maintained by Gemini.
- **Independent Audit (`dot-audit` -> `DOT-REVIEW.md`)**: Initialized and maintained exclusively by Dot. Never create, overwrite, reset, or merge `dot-audit` into `main` from the development side.
- **Status Lifecycle**:
  - `OPEN`: Newly logged finding from `dot-audit/DOT-REVIEW.md` after independent verification.
  - `READY_FOR_REVIEW`: Fix committed on `main` with reproducible verification commands, outputs, and explicitly listed untested items.
  - `VERIFIED`: Marked **only** after Dot's independent re-verification.
  - `REOPENED`: Marked when Dot's re-verification fails.
  - `WONTFIX / DISPUTED`: Documented technical disagreement with evidence (never silently ignored).

## Issue Log

| DOT ID | Severity | Review SHA | Summary | Fix SHA | Changed Files | Verification Command & Result | Untested / Scope Limits | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `CS-001` | P1 | `a7dbf5c8b8c3b4967278880db53d3e7aa54c71fb` | Oversized single payload evicted valid LRU entries before capacity check and returned a tombstoned handle promised as readable in summary | `f4d3cdd8a1c3c894c0ba2c9d24b50101edd8752f` | `EvidenceStore.java`, `JvmLogCompressor.java`, `McpProtocolHandler.java`, `ProtocolAndSecurityTest.java`, `ComparativeEvalTest.java` | `mvn test -Dsurefire.useFile=false` -> `BUILD SUCCESS` (16/16 PASS; `ProtocolAndSecurityTest.cs001OversizedPayloadPreservesExistingEntriesAndSummaryNeverPromisesFakeHandle` verifies 2 small handles remain readable, oversized returns `OVER_CAPACITY`, summary shows `handle_id: NONE (OVER_CAPACITY)` without retrieval promise) | Real MCP client (Claude Code / Codex / Cursor) end-to-end receipt not yet run | `READY_FOR_REVIEW` |
| `CS-002` | P2 | `a7dbf5c8b8c3b4967278880db53d3e7aa54c71fb` | `StdioProxyRunner` blocked on `clientReader.readLine()` when upstream crashed with open stdin and called unbounded `upstream.waitFor()` in `finally` | `f4d3cdd8a1c3c894c0ba2c9d24b50101edd8752f` | `StdioProxyRunner.java`, `McpProtocolHandler.java`, `StdioSubprocessIntegrationTest.java` | `mvn test -Dsurefire.useFile=false` -> `BUILD SUCCESS` (16/16 PASS; `StdioSubprocessIntegrationTest` verifies crash with open stdin emits `-32099` without auto-retry in bounded time, SIGTERM-ignoring child terminates via bounded `destroyForcibly()`, normal bidirectional & stderr drain pass) | Real MCP client process lifecycle receipt not yet run | `READY_FOR_REVIEW` |
| `CS-003` | P1 | `a7dbf5c8b8c3b4967278880db53d3e7aa54c71fb` | Line-by-line `stderr` filtering broke cross-line PEM redaction; `initialize`, `server/discover`, `tools/list`, and other egress paths lacked unified inspection | `f4d3cdd8a1c3c894c0ba2c9d24b50101edd8752f` | `RedactionEngine.java`, `McpProtocolHandler.java`, `StdioProxyRunner.java`, `ProtocolAndSecurityTest.java`, `StdioSubprocessIntegrationTest.java` | `mvn test -Dsurefire.useFile=false` + `mvn -q package -DskipTests` -> `BUILD SUCCESS` (16/16 PASS; fictional placeholder credentials verified across cross-line `stderr` PEM including unclosed block, `initialize`, `server/discover`, `tools/list` description/schema/`_meta`, server requests, notifications, `error`, and `tools/call`) | Regex-based redaction scope limited to documented pattern set; real MCP client receipt and pinned real `mcp_trunc_proxy` benchmark not yet run | `READY_FOR_REVIEW` |
