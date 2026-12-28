# Stage 1 Real-Client Validation & Baseline Comparison Guide

This document defines the reproducible **Stage 1** real-client validation procedure required by [docs/ROADMAP.md](ROADMAP.md) and [docs/ACCEPTANCE.md](ACCEPTANCE.md) before v0.1 can be considered for promotion.

> **Important Scope Boundary**:
> - Automated unit tests, official Java MCP SDK (`2.2.1`) loopback tests, and offline synthetic benchmarks **do not** substitute for real-client receipts.
> - Steps marked **Zero LLM Quota** can be executed locally without calling any LLM API.
> - Steps marked **Authorized LLM E2E** consume model quota and must only be executed after explicit operator authorization.

## 1. Prerequisites

Build the runnable fat JAR (Java 21 LTS):

```bash
mvn test -Dsurefire.useFile=false
mvn -q package -DskipTests
java -jar shield-stdio/target/shield-stdio-0.1.0-SNAPSHOT.jar --help
```

Prepare a local config based on `shield.example.yaml` (replace tool names with your target upstream's read-only log/thread-dump tools; keep `executeDenylist` populated for mutating tools):

```yaml
strictMode: true
failClosedOnUnsupportedContent: false
thresholdBytes: 4096
executeDenylist:
  - execute_sql
  - drop_table
compressAllowlist:
  - fetch_jvm_log
  - get_thread_dump
virtualToolPrefix: "shield_"
cacheTtlSeconds: 900
cacheMaxBytes: 16777216
statsLogPath: "~/.mcp-context-shield/stats.jsonl"
```

## 2. Zero-LLM-Quota Protocol & Tool Smoke (MCP Inspector)

Use the official `@modelcontextprotocol/inspector` against `shield-stdio-0.1.0-SNAPSHOT.jar` wrapping a local `stdio` MCP upstream:

```bash
npx @modelcontextprotocol/inspector \
  java -jar /path/to/shield-stdio-0.1.0-SNAPSHOT.jar \
  --config /path/to/shield.yaml \
  --stats-log /tmp/mcp-shield-inspector-stats.jsonl \
  -- <upstream-command> [upstream-args...]
```

Verify each checkpoint in order:
1. **Handshake (`initialize`)**: Client negotiates `2025-11-25` or `2026-07-28`; proxy returns the exact same protocol version with zero cross-version translation.
2. **Tool Discovery (`tools/list`)**: Upstream tools appear alongside `shield_read_chunk` and `shield_search_output`. Any upstream tool whose name collides with the virtual prefix is not silently overwritten.
3. **Compressed Allowlisted Call (`tools/call`)**: Invoke an allowlisted log/dump tool returning `> 4096` bytes of synthetic JVM stack traces. Verify the response contains:
   - `[MCP-CONTEXT-SHIELD SUMMARY]` header and a `handle` ID
   - `Caused by` chain and business stack frames with exact `L<n>` line numbers
   - Zero raw synthetic secrets (e.g. fake `Bearer`, `Cookie`, or PEM markers replaced with `[REDACTED_*]`)
4. **Evidence Drill-Down (`shield_read_chunk` / `shield_search_output`)**:
   - Call `shield_read_chunk` with the returned `handle`, `startLine`, and `lineCount` -> verify `L<n>:` anchors match the summary.
   - Call `shield_search_output` with a keyword from the synthetic log -> verify exact line hits.
5. **Strict Pass-Through**: Invoke a non-allowlisted tool or structured-output tool -> verify unmodified pass-through (with egress redaction applied).
6. **Numeric-Only Stats**: Run:
   ```bash
   java -jar /path/to/shield-stdio-0.1.0-SNAPSHOT.jar stats --stats-log /tmp/mcp-shield-inspector-stats.jsonl
   ```
   Verify `stats.jsonl` contains only numeric metrics and redacted protocol metadata—never raw log payloads or secrets.

## 3. Real Coding-Agent Client Integration (Authorized LLM E2E)

Configure `mcp-context-shield` as a `stdio` MCP server in **OpenCode** or **Claude Code** (example generic MCP client entry):

```json
{
  "mcpServers": {
    "jvm-logs-shielded": {
      "command": "java",
      "args": [
        "-jar",
        "/path/to/shield-stdio-0.1.0-SNAPSHOT.jar",
        "--config",
        "/path/to/shield.yaml",
        "--stats-log",
        "/tmp/mcp-shield-client-stats.jsonl",
        "--",
        "<upstream-command>",
        "<upstream-arg>"
      ]
    }
  }
}
```

Execute at least one end-to-end fault-diagnosis prompt against a synthetic JVM fault scenario (e.g., HikariCP connection leak + `SQLTransientConnectionException` + `OutOfMemoryError` or thread deadlock) and verify:
- The client completes handshake, tool discovery, compressed `tools/call`, and at least one follow-up `shield_read_chunk` or `shield_search_output` call without JSON-RPC framing errors.
- The agent identifies the true root cause (`Caused by` + business class/line) without hallucinating omitted stack frames.
- Clean process exit leaves no orphan upstream process.

## 4. Head-to-Head Baseline Comparison (`mcp_trunc_proxy`)

Compare `mcp-context-shield` against a pinned commit of `mcp_trunc_proxy` on the **same synthetic JVM fault dataset** (at least 10 scenarios covering OOM, deadlock, HikariCP pool exhaustion, Spring Boot startup failure, and multi-line secret redaction):

| Metric | Raw Upstream | Pinned `mcp_trunc_proxy` (`<commit>`) | `mcp-context-shield` (`<commit>`) |
| --- | --- | --- | --- |
| Estimated input tokens | | | |
| Root-cause `Caused by` retained (%) | | | |
| Business stack frame `L<n>` accuracy (%) | | | |
| Synthetic secret leak count | | | |
| Follow-up chunk/search recovery success | N/A | | |
| Proxy p95 added latency (ms) | N/A | | |

## 5. Receipt Template (Paste Sanitized Results Only)

Never paste real credentials, private hostnames, IPs, or personal paths into receipts.

```markdown
### Stage 1 Validation Receipt
- Date (UTC): YYYY-MM-DD
- `mcp-context-shield` SHA: <full-40-char-sha>
- Client & Version: <MCP Inspector / OpenCode / Claude Code + version>
- Upstream: <synthetic upstream description>
- Protocol Version Negotiated: <2025-11-25 | 2026-07-28>
- Checkpoints:
  - [ ] Handshake & `tools/list` (including `shield_*` virtual tools)
  - [ ] Allowlisted `tools/call` compression + `handle`
  - [ ] `shield_read_chunk` & `shield_search_output` exact `L<n>` verification
  - [ ] Strict pass-through & policy deny
  - [ ] Zero synthetic secret leakage across stdout / stderr / `stats.jsonl`
  - [ ] Clean shutdown (no orphan upstream process)
- Stats CLI Output: <numeric summary only>
```
