# MCP Context Shield (v0.1 Vertical Prototype)

Java 21 single-upstream `stdio` MCP proxy focused on **verifiable, line-number-preserving context compression and egress redaction for Java/JVM fault troubleshooting**.

> **Status**: v0.1 vertical prototype undergoing Stage 1 validation and independent audit. Not approved for v0.1 release until real-client end-to-end receipts and independent audit verification pass.

## Key Properties
- **Same-version in/out**: Classic (`2025-11-25`) and Modern (`2026-07-28`) passthrough with zero cross-version translation.
- **Strict contract**: Compresses only explicitly allowlisted, observed (`tools/list`), non-`outputSchema`, non-`structuredContent`, completed, single plain-text responses without extra item metadata.
- **Redact-first pipeline**: Multi-line-preserving egress redaction runs before summarization, indexing, and caching; covers `content`, `error`, `_meta`, upstream `stderr`, and virtual tool outputs.
- **Zero external services / zero extra LLM calls**: Deterministic JVM evidence extraction (`Caused by` chains, business stack frames, thread/lock summary, exact `L<n>` line anchors, and `INSUFFICIENT_EVIDENCE_WARNING`).

## Pinned Dependencies
- Java 21 LTS (`maven.compiler.release=21`)
- `io.modelcontextprotocol.sdk:mcp-bom:2.2.1` (`mcp-core`, `mcp-json-jackson2`)
- `com.fasterxml.jackson:jackson-bom:2.18.2` (`jackson-databind`)
- `org.yaml:snakeyaml:2.3`
- `org.junit:junit-bom:5.11.4` (`junit-jupiter`)

## Reproducible Build & Test Commands
```bash
mvn test -Dsurefire.useFile=false
mvn package -DskipTests
```

## Quick Run (Single-Upstream `stdio`)
```bash
java -jar shield-stdio/target/shield-stdio-0.1.0-SNAPSHOT.jar \
  --config shield.example.yaml \
  --stats-log /tmp/mcp-shield-stats.jsonl \
  -- <your-upstream-mcp-command> [args...]
```

View numeric-only stats:
```bash
java -jar shield-stdio/target/shield-stdio-0.1.0-SNAPSHOT.jar stats --stats-log /tmp/mcp-shield-stats.jsonl
```

## Operational Notes (`stdio` Shutdown & Oversized `stderr` Guardrails)
- **Shutdown admission freeze & deterministic pending termination**: On shutdown, `StdioProxyRunner` freezes admission of new client requests and virtual tool calls before draining, then emits exactly one `-32099` unknown-outcome JSON-RPC error for each unresolved accepted request (while client stdout remains writable) without auto-retrying.
- **Bounded `stderr` drain cap**: Normal short diagnostic lines on upstream `stderr` are streamed and redacted continuously. Only when an upstream emits an **unterminated oversized `stderr` line** exceeding the bounded drain cap (`max(16 * maxStderrLineChars, 16384)` chars) does the proxy emit a conservative placeholder and close its `stderr` reader to protect heap memory; exact upstream subprocess behavior when its `stderr` pipe closes depends on the OS and runtime.

## Documentation
- Architecture & tech choices: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- [Compressor tuning and evidence verification](docs/COMPRESSOR_TUNING.md)
- Roadmap: [docs/ROADMAP.md](docs/ROADMAP.md)
- Acceptance criteria: [docs/ACCEPTANCE.md](docs/ACCEPTANCE.md)
- Stage 1 real-client validation guide: [docs/CLIENT_VALIDATION.md](docs/CLIENT_VALIDATION.md)
- Independent review tracker: [docs/REVIEW_TRACKER.md](docs/REVIEW_TRACKER.md)
- Protocol compatibility matrix: [PROTOCOL_MATRIX.md](PROTOCOL_MATRIX.md)
- Threat model & security boundaries: [SECURITY.md](SECURITY.md)
