package io.github.mcpshield.stdio;

import io.github.mcpshield.core.EvidenceStore;
import io.github.mcpshield.core.JvmLogCompressor;
import io.github.mcpshield.core.McpProtocolHandler;
import io.github.mcpshield.core.RedactionEngine;
import io.github.mcpshield.core.ShieldConfig;
import io.github.mcpshield.core.StatsLogger;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintStream;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Single-upstream stdio proxy powered by Java 21 Virtual Threads.
 * Enforces:
 * - Bounded incremental line reading DURING read (never allocating unbounded heap for oversized frames/stderr).
 * - Differentiated policies for client stdin frames, upstream stdout frames, and upstream stderr diagnostics.
 * - Stateful multi-line egress redaction on upstream stdout AND upstream stderr.
 * - Unexpected upstream exit detection even while client stdin remains open, plus bounded shutdown wait.
 */
public final class StdioProxyRunner {

    public static final int DEFAULT_MAX_FRAME_CHARS = 8 * 1024 * 1024; // 8 MiB chars
    public static final int DEFAULT_MAX_STDERR_LINE_CHARS = 65_536;    // 64 KiB chars
    private static final long DEFAULT_GRACE_SHUTDOWN_MS = 2_000L;
    private static final long DEFAULT_FORCE_SHUTDOWN_MS = 2_000L;

    private final ShieldConfig config;
    private final List<String> upstreamCommand;
    private final String sessionId;
    private final String upstreamId;
    private final long graceShutdownMs;
    private final long forceShutdownMs;
    private final int maxFrameChars;
    private final int maxStderrLineChars;

    record BoundedLine(String content, boolean oversized, long totalCharsRead) {}

    /**
     * Reads one line incrementally up to maxChars without allocating beyond O(maxChars) memory.
     * If a line exceeds maxChars, stops buffering immediately and drains the remainder until '\n' or EOF.
     */
    static BoundedLine readLineBounded(Reader reader, int maxChars) throws IOException {
        StringBuilder sb = new StringBuilder(Math.min(256, maxChars));
        long total = 0L;
        boolean oversized = false;
        int ch;
        while ((ch = reader.read()) != -1) {
            if (ch == '\n') {
                // Strip trailing '\r' for CRLF compatibility
                if (!oversized && sb.length() > 0 && sb.charAt(sb.length() - 1) == '\r') {
                    sb.setLength(sb.length() - 1);
                }
                return new BoundedLine(sb.toString(), oversized, total);
            }
            total++;
            if (!oversized) {
                if (sb.length() < maxChars) {
                    sb.append((char) ch);
                } else {
                    oversized = true;
                }
            }
        }
        if (total == 0L) {
            return null; // EOF
        }
        if (!oversized && sb.length() > 0 && sb.charAt(sb.length() - 1) == '\r') {
            sb.setLength(sb.length() - 1);
        }
        return new BoundedLine(sb.toString(), oversized, total);
    }

    public StdioProxyRunner(ShieldConfig config, List<String> upstreamCommand) {
        this(config, upstreamCommand, DEFAULT_GRACE_SHUTDOWN_MS, DEFAULT_FORCE_SHUTDOWN_MS,
                DEFAULT_MAX_FRAME_CHARS, DEFAULT_MAX_STDERR_LINE_CHARS);
    }

    StdioProxyRunner(ShieldConfig config, List<String> upstreamCommand, long graceShutdownMs, long forceShutdownMs) {
        this(config, upstreamCommand, graceShutdownMs, forceShutdownMs,
                DEFAULT_MAX_FRAME_CHARS, DEFAULT_MAX_STDERR_LINE_CHARS);
    }

    StdioProxyRunner(ShieldConfig config, List<String> upstreamCommand, long graceShutdownMs, long forceShutdownMs,
                     int maxFrameChars, int maxStderrLineChars) {
        this.config = config;
        this.upstreamCommand = List.copyOf(upstreamCommand);
        this.sessionId = "sess_" + UUID.randomUUID().toString().replace("-", "").substring(0, 12);
        this.upstreamId = String.join(" ", upstreamCommand);
        this.graceShutdownMs = Math.max(50L, graceShutdownMs);
        this.forceShutdownMs = Math.max(50L, forceShutdownMs);
        this.maxFrameChars = Math.max(64, maxFrameChars);
        this.maxStderrLineChars = Math.max(64, maxStderrLineChars);
    }

    public int run(InputStream clientIn, OutputStream clientOut, PrintStream proxyErr) throws Exception {
        ProcessBuilder pb = new ProcessBuilder(upstreamCommand);
        pb.redirectErrorStream(false);
        Process upstream = pb.start();

        RedactionEngine redactor = new RedactionEngine();
        RedactionEngine.StreamingLineRedactor stderrRedactor = redactor.newStreamingLineRedactor();
        RedactionEngine.StreamingLineRedactor nonJsonStdoutRedactor = redactor.newStreamingLineRedactor();
        EvidenceStore store = new EvidenceStore(config.cacheTtlSeconds(), config.cacheMaxBytes());
        JvmLogCompressor compressor = new JvmLogCompressor(config.businessPackagePrefixes());
        StatsLogger stats = new StatsLogger(config.statsLogPath() != null ? Path.of(config.statsLogPath()) : null);
        McpProtocolHandler handler = new McpProtocolHandler(
                config, redactor, store, compressor, stats, sessionId, upstreamId
        );

        BufferedWriter clientWriter = new BufferedWriter(new OutputStreamWriter(clientOut, StandardCharsets.UTF_8));
        BufferedWriter upstreamWriter = new BufferedWriter(new OutputStreamWriter(upstream.getOutputStream(), StandardCharsets.UTF_8));
        Object clientWriteLock = new Object();
        Object upstreamWriteLock = new Object();

        CountDownLatch sessionDone = new CountDownLatch(1);
        AtomicBoolean clientEof = new AtomicBoolean(false);
        AtomicBoolean closing = new AtomicBoolean(false);
        AtomicBoolean upstreamOversizedFrame = new AtomicBoolean(false);

        // 1. Upstream stderr -> Bounded incremental reader -> Stateful cross-line redactor -> Proxy stderr
        Thread stderrPump = Thread.ofVirtual().name("mcp-shield-stderr").start(() -> {
            try (BufferedReader errReader = new BufferedReader(
                    new InputStreamReader(upstream.getErrorStream(), StandardCharsets.UTF_8))) {
                BoundedLine bounded;
                while ((bounded = readLineBounded(errReader, maxStderrLineChars)) != null) {
                    String scrubbed = stderrRedactor.redactStreamLine(bounded.content());
                    if (bounded.oversized()) {
                        proxyErr.println("[upstream-stderr] " + scrubbed
                                + " [truncated oversized stderr line: " + bounded.totalCharsRead() + " chars]");
                    } else {
                        proxyErr.println("[upstream-stderr] " + scrubbed);
                    }
                }
            } catch (IOException ignored) {
            }
        });

        // 2. Upstream stdout -> Bounded incremental reader -> ProtocolHandler -> Client stdout
        Thread upstreamOutPump = Thread.ofVirtual().name("mcp-shield-upstream-out").start(() -> {
            try (BufferedReader upReader = new BufferedReader(
                    new InputStreamReader(upstream.getInputStream(), StandardCharsets.UTF_8))) {
                BoundedLine bounded;
                while ((bounded = readLineBounded(upReader, maxFrameChars)) != null) {
                    if (bounded.oversized()) {
                        // Never allocate or parse oversized protocol frame; fail pending calls cleanly via shutdown
                        upstreamOversizedFrame.set(true);
                        proxyErr.println("[mcp-shield] Upstream stdout frame exceeded max limit ("
                                + bounded.totalCharsRead() + " > " + maxFrameChars
                                + " chars); terminating session cleanly without auto-retry");
                        sessionDone.countDown();
                        break;
                    }
                    String line = bounded.content();
                    if (line.isBlank()) {
                        continue;
                    }
                    McpProtocolHandler.Action action = handler.onUpstreamMessage(line);
                    if (action.respondToClient() != null) {
                        writeLine(clientWriter, clientWriteLock, action.respondToClient());
                    } else {
                        String redactedNonJson = nonJsonStdoutRedactor.redactStreamLine(line);
                        if (!line.trim().startsWith("{")) {
                            proxyErr.println("[mcp-shield] Ignored non-JSON upstream stdout line: "
                                    + (redactedNonJson.length() > 160 ? redactedNonJson.substring(0, 160) + "..." : redactedNonJson));
                        }
                    }
                }
            } catch (IOException ignored) {
            } finally {
                if (!clientEof.get()) {
                    sessionDone.countDown();
                }
            }
        });

        // Watchdog: if upstream process exits even without closing inherited FDs, unblock sessionDone
        upstream.onExit().thenRun(() -> {
            if (!clientEof.get()) {
                sessionDone.countDown();
            }
        });

        // 3. Client stdin -> Bounded incremental reader -> ProtocolHandler -> Upstream stdin
        Thread clientInPump = Thread.ofVirtual().name("mcp-shield-client-in").start(() -> {
            try (BufferedReader clientReader = new BufferedReader(
                    new InputStreamReader(clientIn, StandardCharsets.UTF_8))) {
                BoundedLine bounded;
                while (!closing.get() && (bounded = readLineBounded(clientReader, maxFrameChars)) != null) {
                    if (bounded.oversized()) {
                        proxyErr.println("[mcp-shield] Rejected oversized client frame ("
                                + bounded.totalCharsRead() + " > " + maxFrameChars + " chars)");
                        String errJson = "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32600,"
                                + "\"message\":\"Client request frame exceeded maximum allowed size ("
                                + maxFrameChars + " chars)\"}}";
                        writeLine(clientWriter, clientWriteLock, errJson);
                        continue;
                    }
                    String line = bounded.content();
                    if (line.isBlank()) {
                        continue;
                    }
                    if (!upstream.isAlive()) {
                        proxyErr.println("[mcp-shield] Upstream process exited unexpectedly (code=" + upstream.exitValue() + ")");
                        break;
                    }
                    McpProtocolHandler.Action action = handler.onClientMessage(line);
                    if (action.respondToClient() != null) {
                        writeLine(clientWriter, clientWriteLock, action.respondToClient());
                    }
                    if (action.forwardToUpstream() != null) {
                        writeLine(upstreamWriter, upstreamWriteLock, action.forwardToUpstream());
                    }
                }
            } catch (IOException ignored) {
            } finally {
                clientEof.set(true);
                try {
                    synchronized (upstreamWriteLock) {
                        upstreamWriter.close();
                    }
                } catch (IOException ignored) {
                }
                sessionDone.countDown();
            }
        });

        try {
            sessionDone.await();
        } finally {
            closing.set(true);
            clientInPump.interrupt();
            try {
                synchronized (upstreamWriteLock) {
                    upstreamWriter.close();
                }
            } catch (IOException ignored) {
            }

            // Bounded upstream shutdown: never hang indefinitely on waitFor()
            boolean exited = upstream.waitFor(graceShutdownMs, TimeUnit.MILLISECONDS);
            if (!exited) {
                proxyErr.println("[mcp-shield] Upstream did not exit within " + graceShutdownMs + "ms; sending destroy()");
                upstream.destroy();
                exited = upstream.waitFor(forceShutdownMs, TimeUnit.MILLISECONDS);
                if (!exited) {
                    proxyErr.println("[mcp-shield] Upstream ignored destroy(); sending destroyForcibly()");
                    upstream.destroyForcibly();
                    upstream.waitFor(forceShutdownMs, TimeUnit.MILLISECONDS);
                }
            }
            int exitCode = upstream.isAlive() ? 137 : upstream.exitValue();

            // Wait bounded time for stdout/stderr pumps to finish draining
            upstreamOutPump.join(graceShutdownMs);
            stderrPump.join(graceShutdownMs);

            // Emit clear JSON-RPC errors for any still-pending client calls (never auto-retry)
            String reason = upstreamOversizedFrame.get()
                    ? "upstream_frame_exceeded_limit=" + maxFrameChars
                    : "exitCode=" + exitCode;
            List<String> pendingErrors = handler.failAllPendingClientCalls(reason);
            for (String errJson : pendingErrors) {
                try {
                    writeLine(clientWriter, clientWriteLock, errJson);
                } catch (IOException ignored) {
                }
            }

            store.clearSession(sessionId);
            return exitCode;
        }
    }

    private static void writeLine(BufferedWriter writer, Object lock, String json) throws IOException {
        synchronized (lock) {
            writer.write(json);
            writer.newLine();
            writer.flush();
        }
    }
}
