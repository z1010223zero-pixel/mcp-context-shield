# Architecture & Technology Selection

## 1. Problem Statement
Generic MCP truncation proxies (`head/tail` excerpts) frequently drop the actual root cause of Java/JVM production logs when the failure (`Caused by` chain, `OutOfMemoryError`, blocked thread monitor, or pool timeout) is buried in the middle of a 50–150 KB log payload. Meanwhile, raw tool outputs often contain credentials or PII that must never be persisted unredacted or leaked back into the model context.

`mcp-context-shield` v0.1 is a **Java 21 single-upstream `stdio` MCP proxy** focused on **verifiable, line-number-preserving evidence compression and egress redaction** for Java/JVM troubleshooting.

## 2. Technology Selection
- **Language & Runtime**: Java 21 LTS (uses Virtual Threads in `shield-stdio` for lightweight concurrent `stdin`/`stdout`/`stderr` pumping).
- **MCP Protocol Dependency**: Pinned to `io.modelcontextprotocol.sdk:mcp-bom:2.2.1` (`mcp-core`, `mcp-json-jackson2`).
- **Serialization & Config**: Jackson `2.18.2` + SnakeYAML `2.3`.
- **Zero External Services & Zero Extra LLM Calls**: No MySQL, no Redis, and no proxy-side LLM summarization calls. All redaction and JVM evidence extraction are deterministic.
- **Deferred Scope (Not in v0.1)**: Streamable HTTP transport, GraalVM Native Image, and Spring Boot Starter are intentionally deferred until real-client end-to-end validation passes.

## 3. Module Layout
- `shield-core`:
  - `ShieldConfig`: Separates execution policy (`executeAllowlist`/`executeDenylist`) from compression policy (`compressAllowlist`), plus `strictMode` and `failClosedOnUnsupportedContent`.
  - `RedactionEngine`: Multi-line-first egress redaction (replaces multi-line PEM private keys with equal-line-count markers so 1-indexed original line numbers never drift) + recursive JSON tree scrubbing for `error`, `_meta`, and non-compressed responses.
  - `EvidenceStore`: Session- and upstream-scoped in-memory cache for **already-redacted** text with TTL expiration, LRU byte cap, and explicit status codes (`ACCESS_DENIED`, `HANDLE_EXPIRED`, `HANDLE_EVICTED`). Never re-executes upstream tools.
  - `JvmLogCompressor`: Deterministic extractor for `Caused by` chains, business package stack frames, framework frame folding, thread state counts, blocked lock contention, JVM/timeout signals, exact `L<n>` anchors, and `INSUFFICIENT_EVIDENCE_WARNING` for negative cases.
  - `McpProtocolHandler`: Same-version-in/out Classic (`2025-11-25`) and Modern (`2026-07-28`) JSON-RPC 2.0 state machine with bounded `clientPending` (`max=256`), strict JSON-RPC ID validation, duplicate in-flight ID rejection, and zero unbounded server-side pending state (preserving strict bidirectional same-ID isolation).
  - `StatsLogger`: Numeric/enum-only JSONL metrics (zero bodies, zero arguments, zero credentials).
- `shield-stdio`:
  - `StdioProxyRunner`: Spawns a single trusted upstream subprocess, redacts upstream `stderr`, ignores dirty non-JSON `stdout` lines safely, and enforces an 8 MiB frame guard.
  - `ShieldStdioMain`: CLI entrypoint (`--config`, `--stats-log`, `stats`).
- `shield-eval`:
  - `FaultFixtures` & `ComparativeEvalTest`: 5 synthetic Java/JVM fault logs (including a negative control where the only valid conclusion is `INSUFFICIENT_EVIDENCE`) comparing Direct, a built-in head/tail baseline, and Shield v0.1 offline.

## 4. Data Flow Pipeline
```text
Client stdin
  -> McpProtocolHandler.onClientMessage()
     [virtual tools handled locally | execution policy check (allow verbatim or reject -32001)]
  -> Upstream stdin
  -> Upstream stdout
  -> McpProtocolHandler.onUpstreamMessage()
     [1. Egress redaction on _meta / error / strict-mode small bodies]
     [2. Strict compressibility contract check (allowlist + observed in tools/list + no outputSchema + no structuredContent + completed + single plain-text item with no extra metadata)]
     [3. Redact FIRST (line-number-preserving) -> Store redacted text -> JvmLogCompressor -> Return summary + handle_id]
  -> Client stdout
```
