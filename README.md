# MCP Context Shield (`v0.1.0-preview`)

[![CI](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/workflows/ci.yml/badge.svg)](https://github.com/z1010223zero-pixel/mcp-context-shield/actions/workflows/ci.yml)
[![Pre-release](https://img.shields.io/badge/release-v0.1.0--preview-orange)](https://github.com/z1010223zero-pixel/mcp-context-shield/releases/tag/v0.1.0-preview)
[![Java 21](https://img.shields.io/badge/Java-21%2B-ED8B00?logo=openjdk&logoColor=white)](pom.xml)
[![MCP Protocol](https://img.shields.io/badge/MCP-2025--11--25%20%7C%202026--07--28-blue)](PROTOCOL_MATRIX.md)
[![Token Reduction](https://img.shields.io/badge/Stage%202%20Reduction-96.77%25-brightgreen)](docs/EXTRACTOR_CONTRACTS.md)
[![Redact First](https://img.shields.io/badge/Security-Redact--First-success)](SECURITY.md)

A Java 21 single-upstream `stdio` MCP proxy for **verifiable, line-number-preserving context compression and egress redaction** on Java/JVM fault logs — **zero extra LLM calls, zero external services**.

> [!IMPORTANT]
> **Honest Preview Status (`v0.1.0-preview`)**: All Stage 0/2 deterministic extractors, redaction fixes, and offline evaluations pass CI. Stage 1 independent audit item **`CS-008`** (live blind multi-turn equal-budget LLM evaluation & mature third-party Modern `2026-07-28` client) remains **`OPEN`**.

## Why Use This? (Offline Benchmark)

Measured on the 8 synthetic Stage 2 Java/JVM fault fixtures in `ComparativeEvalTest` (summary **plus** all blind 12-line `read_chunk` verification calls; zero LLM quota):

| Strategy | Estimated Tokens | Reduction | Exact `L<n>` Anchors | Evidence Recall | Secrets Leaked |
|---|---:|---:|---:|---:|---:|
| Raw JVM log | `112,097` | — | — | — | Unredacted |
| Naive head/tail | `~9,720` (`1,215`/case) | ~91% | — | **MISS** | Unredacted |
| **MCP Context Shield** | **`3,621`** | **`96.77%`** | **`40/40 (100%)`** | **`8/8 (100%)`** | **`0`** |

See [docs/EXTRACTOR_CONTRACTS.md](docs/EXTRACTOR_CONTRACTS.md) for per-case numbers (`case11_oom_gc_spikes` through `case18_partial_deadlock`), trigger heuristics, and non-goals.

## 60-Second Quickstart

### 1. Download or Build the Runnable JAR
Download `mcp-context-shield-0.1.0-preview.jar` from [Releases](https://github.com/z1010223zero-pixel/mcp-context-shield/releases/tag/v0.1.0-preview), or build locally:

```bash
mvn -B package -DskipTests
# Outputs shield-stdio/target/shield-stdio-0.1.0-SNAPSHOT.jar
```

### 2. Wrap Your Upstream MCP Server (Claude Desktop / Cursor / OpenCode)
Copy [`examples/claude-desktop-mcp-config.json`](examples/claude-desktop-mcp-config.json) or [`examples/cursor-mcp-config.json`](examples/cursor-mcp-config.json) and replace the placeholder paths:

```json
{
  "mcpServers": {
    "jvm-diag-shielded": {
      "command": "java",
      "args": [
        "-jar",
        "/path/to/mcp-context-shield-0.1.0-preview.jar",
        "--config",
        "/path/to/shield.example.yaml",
        "--stats-log",
        "/tmp/mcp-shield-stats.jsonl",
        "--",
        "<your-upstream-mcp-command>",
        "<arg1>"
      ]
    }
  }
}
```

View numeric-only compression stats anytime:

```bash
java -jar /path/to/mcp-context-shield-0.1.0-preview.jar stats --stats-log /tmp/mcp-shield-stats.jsonl
```

## Key Properties

- **Same-version in/out**: Classic (`2025-11-25`) and Modern (`2026-07-28`) passthrough with zero cross-version translation.
- **Strict contract**: Compresses only explicitly allowlisted, observed (`tools/list`), non-`outputSchema`, non-`structuredContent`, completed, single plain-text responses without extra item metadata.
- **Redact-first pipeline**: Multi-line-preserving egress redaction runs **before** summarization, indexing, and caching — covering `content`, `error`, `_meta`, upstream `stderr`, virtual tool outputs, HTTP `@`-passwords, JDBC IPv6/semicolon secrets, JSON-escaped credentials, and split PEM private keys.
- **Deterministic JVM extractors**: OOM/GC >500ms spikes, Spring startup causal chains, Java-level deadlocks, HTTP 502/503/504 & timeout cascades, explicit UTF-8 summary byte budget (`DEFAULT_MAX_SUMMARY_BYTES=8192`), exact `L<n>` line anchors, and `INSUFFICIENT_EVIDENCE_WARNING`.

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

## Operational Notes (`stdio` Shutdown & Oversized `stderr` Guardrails)

- **Shutdown admission freeze & deterministic pending termination**: On shutdown, `StdioProxyRunner` freezes admission of new client requests and virtual tool calls before draining, then emits exactly one `-32099` unknown-outcome JSON-RPC error for each unresolved accepted request (while client stdout remains writable) without auto-retrying.
- **Bounded `stderr` drain cap**: Normal short diagnostic lines on upstream `stderr` are streamed and redacted continuously. When an upstream emits an **unterminated oversized `stderr` line** exceeding the drain cap (`max(16 * maxStderrLineChars, 16384)` chars), the proxy emits a single conservative placeholder and continues discarding the remaining `stderr` stream to protect heap memory without immediately closing the upstream pipe (total discarded I/O is not bounded, and normal `stderr` forwarding does not resume afterward).

## Documentation

- Extractor contracts & Stage 2 metrics: [docs/EXTRACTOR_CONTRACTS.md](docs/EXTRACTOR_CONTRACTS.md)
- Compressor tuning & evidence verification: [docs/COMPRESSOR_TUNING.md](docs/COMPRESSOR_TUNING.md)
- Architecture & tech choices: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Roadmap: [docs/ROADMAP.md](docs/ROADMAP.md)
- Acceptance criteria: [docs/ACCEPTANCE.md](docs/ACCEPTANCE.md)
- Stage 1 real-client validation guide: [docs/CLIENT_VALIDATION.md](docs/CLIENT_VALIDATION.md)
- Independent review tracker: [docs/REVIEW_TRACKER.md](docs/REVIEW_TRACKER.md)
- Protocol compatibility matrix: [PROTOCOL_MATRIX.md](PROTOCOL_MATRIX.md)
- Threat model & security boundaries: [SECURITY.md](SECURITY.md)
