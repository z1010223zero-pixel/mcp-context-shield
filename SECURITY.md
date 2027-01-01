# Security Boundaries & Threat Model (v0.1)

## Explicit Non-Goals (What This Proxy Is NOT)
- **Not a sandbox**: This proxy cannot prevent an upstream MCP subprocess from making outbound network calls, reading arbitrary files, or executing OS commands.
- **Not a complete enterprise DLP/security gateway**: Pattern-based redaction reduces accidental secret exposure in known formats; it does **not** guarantee zero leakage against unknown or obfuscated credential formats.
- **Tool metadata is not authorization**: Neither tool names nor `readOnlyHint` are treated as security proofs.

## Enforced Controls (v0.1)
1. **Separated Policies**:
   - `executeAllowlist` / `executeDenylist` govern whether a `tools/call` is forwarded to upstream.
   - `compressAllowlist` governs whether a tool's eligible plain-text response may be compressed (default empty = compress nothing unless explicitly allowed).
2. **Input Arguments**:
   - Arguments are either forwarded verbatim or rejected with JSON-RPC error `-32001`; business parameters are never silently mutated.
3. **Strict Egress Pipeline (`Redact -> Summarize/Index -> Cache`)**:
   - Raw unredacted text is **never** written to cache or search indexes.
   - In `strictMode: true`, responses **below** `thresholdBytes` are also redacted.
   - Full egress redaction covers `result.content`, `result._meta`, `error.message`, `error.data`, upstream `stderr`, and virtual tool (`read_chunk` / `search_output`) responses.
4. **Line-Number-Preserving Multi-Line Redaction**:
   - Multi-line PEM private keys are replaced with an equal number of `[REDACTED:PRIVATE_KEY:LINE_k]` lines so original 1-indexed line numbers remain exact across the entire document.
5. **Scoped Evidence Handles**:
   - Each `handle_id` is bound to `(sessionId, upstreamId, TTL, maxBytes)`.
   - Cross-session / cross-upstream reads return `ACCESS_DENIED`.
   - Expired handles return `HANDLE_EXPIRED`; LRU-evicted handles return `HANDLE_EVICTED`.
   - Virtual read/search tools **never** re-execute the upstream tool.
6. **Privacy-Safe Metrics (`stats.jsonl`)**:
   - Logs ONLY generated `timestamp`, allowlisted `action` enum, and non-negative numeric counters (`rawBytes`, `outBytes`, `estRawTokens`, `estOutTokens`, `redactions`, `latencyMs`). Caller-supplied strings (`sessionId`, `protocol`, `tool`) are intentionally stripped; zero bodies, zero arguments, zero credentials.
   - Appends are synchronized via a same-JVM lock (not cross-process file locking), malformed/partial lines are skipped on aggregation, and pre-existing log files created by older builds are not retroactively rewritten.

## Verified concurrency and isolation

`ProtocolConcurrencyAndStressTest` runs 16 in-process sessions (eight Classic and eight Modern) with separate handlers sharing one `EvidenceStore` and upstream ID. Sessions reuse request IDs and pagination cursors. The suite checks distinct evidence handles, stable redaction and line anchors, and denial of every tested foreign `shield_read_chunk` request without changing LRU order.

Only completed discovery chains publish tool contracts. Undiscovered tools and schema-bearing, structured, multi-item, image or error responses remain uncompressed. A 2 MiB single-line Unicode input above the cache cap produces a bounded, valid UTF-8 summary with `NONE (OVER_CAPACITY)` and preserves existing entries. The byte cap is shared, so accepted writes can evict another session’s evidence.
