# Changelog

All notable changes to `mcp-context-shield` are documented in this file.

## [Unreleased]

Stage 2 deterministic extraction, redaction, and stdio proxy hardening (note: `CS-008` remains `OPEN` pending independent re-audit):

### Protocol lifecycle

- Keep rejected requests from changing protocol detection, enforce pending limits for synchronous virtual calls, and ignore unmatched or malformed upstream responses with valid IDs.
- Bound JSON nesting to 256 levels. Omit raw diagnostics from standard JSON-RPC request errors, transport failures and configuration read errors.

### Stdio lifecycle and CLI

- Propagate runner interruption after stopping the upstream child. Reject unsupported `Content-Length` envelopes on either NDJSON pipe so their bodies cannot be processed as independent messages.
- Reject option-like path values and blank upstream commands. Omit missing stats paths from CLI output.
- Add JVM subprocess coverage for fragmented frames, stderr floods, early EOF, nonzero exits, child cleanup and CLI diagnostics.

### Security & Redaction

- Avoided repeated URI scheme scans and recursive matching of percent-encoded whitespace. A second log redaction pass now skips an exact query marker while still masking any appended data.

- Skip malformed UTF-8 stats rows and avoid overflow when estimating tokens for very large strings. Strip ANSI CSI sequences and binary controls from JVM summaries and recheck the cleaned text for sensitive fields.

- Redact password-only Redis and Redis TLS URLs and JWTs with short claims payloads. Upstream list-change messages with an explicit null ID no longer invalidate the tool catalog.
- Rejected JSON-RPC batch arrays / non-object client messages and non-string `method` values with `-32600` in `McpProtocolHandler`, closing a policy-bypass path where batch arrays forwarded directly to upstream.
- Clamped negative numeric metrics in `StatsLogger.record`, used saturating addition in `StatsLogger.aggregate`, and redacted missing stats paths in `ShieldStdioMain.formatStats`.
- Scoped `EvidenceStore` expired/evicted tombstones by `(sessionId, upstreamId, handleId)` to eliminate cross-session tombstone existence probing, and guarded `storeRedacted` against `null`/blank handle IDs from custom suppliers.
- Fixed `RedactionEngine` leaking secret suffixes after doubled apostrophes (`''`) in YAML single-quoted values (`#23`).
- Hardened JSON-RPC envelope validation and adversarial redaction rules (`#16`).
- Sanitized `ShieldStdioMain` CLI errors and validated `--stats` / `--stats-log` flags early before spawning upstream (`#20`).

### Stability & Extraction

- Bounded backtracking on malformed GC tags, HTTP statuses and truncation markers. JVM fixture timestamps and counters now use locale-independent digits.
- Clamped negative `thresholdBytes` values to zero. JVM summaries now count CRLF, LF and lone CR as line breaks and preserve the OOM diagnostic when a long prefix would hide it.
- Fixed `JvmLogCompressor` failing to mark `has_caused_by_chain` when a `Caused by:` line itself carried the first downstream signal (`#22`).
- Capped YAML config loading at 1 MiB, recovered truncated JSONL tails, and skipped oversized stats rows (`#21`).
- Hardened regex search overflow handling, `Suppressed` chains, proxy frames, and JUL log boundaries (`#19`).
- Prevented double-counting Spring OOM entries and preserved anchors under tight UTF-8 budgets (`#18`).
- Saturated search integer arguments before narrowing (`CS-016`) and decoupled exception-chain span scanning from the 8-chain render cap (`CS-017`).
- Hardened stderr draining, stdout diagnostics, and reader shutdown join in `StdioProxyRunner` (`#17`).

### Tests

- Added concurrent UTF-8 comparisons, double-redaction checks and one-second limits per adversarial input. The Stage 2 evaluation now asserts the reported 96.76% reduction and all 40 anchors.
- Added pure-JVM `StdioFramingAndCancellationEdgeTest` covering batch/policy bypass rejection, >1 MiB single-line frames, unterminated EOF bursts, control characters, virtual tool malformed arguments, and allowlist/denylist precedence.
- Added `RedactionFuzzAndConcurrencyStressTest` (288 deterministic redaction cases + 16-thread / 8-session `EvidenceStore` stress test), `MultiChainAndPolicyBoundaryTest`, and `ShieldCliAndBurstResilienceTest`.

## [v0.1.0-preview]

Initial public preview release:
- Single-upstream Java 21 stdio proxy (`shield-stdio`) with virtual-thread framing, bounded line reading, and stateful cross-line egress redaction.
- Deterministic JVM log extraction (`shield-core`) with cached redacted evidence handles (`shield_read_chunk`, `shield_search_output`).
- Offline comparative evaluation harness (`shield-eval`) reporting Stage 2 `96.76%` token reduction across 8 cases with `40/40` exact summary and blind chunk anchors.
- IDE MCP configuration examples and preview documentation.
