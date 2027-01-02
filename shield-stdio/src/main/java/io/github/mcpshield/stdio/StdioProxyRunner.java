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
import com.fasterxml.jackson.databind.JsonNode;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

/**
 * Single-upstream stdio proxy powered by Java 21 Virtual Threads.
 * Enforces:
 * - Bounded incremental line reading DURING read (O(maxChars) heap) with identical LF/CRLF boundary
 *   semantics and bounded overflow handling even when no newline terminator arrives.
 * - Differentiated policies for client stdin frames, upstream stdout frames, and upstream stderr diagnostics.
 * - Non-blocking concurrent execution of local virtual tools (shield_read_chunk / shield_search_output)
 *   on the same stdio connection so heavy searches never block reads on other handles.
 * - Stateful multi-line egress redaction on upstream stdout AND upstream stderr.
 * - Unexpected upstream exit detection even while client stdin remains open, plus bounded shutdown wait.
 */
public final class StdioProxyRunner {

    public static final int DEFAULT_MAX_FRAME_CHARS = 8 * 1024 * 1024; // 8 MiB chars
    public static final int DEFAULT_MAX_STDERR_LINE_CHARS = 65_536;    // 64 KiB chars
    private static final long DEFAULT_GRACE_SHUTDOWN_MS = 2_000L;
    private static final long DEFAULT_FORCE_SHUTDOWN_MS = 2_000L;
    public static final int DEFAULT_MAX_CONCURRENT_VIRTUAL_TOOLS = 4;

    private final ShieldConfig config;
    private final List<String> upstreamCommand;
    private final String sessionId;
    private final String upstreamId;
    private final long graceShutdownMs;
    private final long forceShutdownMs;
    private final int maxFrameChars;
    private final int maxStderrLineChars;
    private final long searchStepBudget;
    private final long searchTimeoutMs;
    private final int maxConcurrentVirtualTools;
    private final Consumer<McpProtocolHandler.VirtualToolDispatch> virtualToolExecutionHook;

    record BoundedLine(String content, boolean oversized, boolean unterminatedOverflow, long totalCharsRead) {}

    /**
     * Reads one logical line incrementally up to maxChars without allocating beyond O(maxChars) memory.
     * Enforces identical logical length semantics for LF ('\n') and CRLF ('\r\n') terminators.
     *
     * When stopOnOverflow is true, returns immediately once payload exceeds maxChars (without waiting
     * for '\n' or EOF). When stopOnOverflow is false, drains up to maxDrainChars looking for '\n';
     * if maxDrainChars is reached without '\n', returns with unterminatedOverflow=true.
     */
    static BoundedLine readLineBounded(Reader reader, int maxChars, boolean stopOnOverflow, long maxDrainChars) throws IOException {
        return readLineBounded(reader, maxChars, stopOnOverflow, maxDrainChars, null);
    }

    static BoundedLine readLineBounded(
            Reader reader,
            int maxChars,
            boolean stopOnOverflow,
            long maxDrainChars,
            Consumer<String> oversizedChunkObserver
    ) throws IOException {
        StringBuilder sb = new StringBuilder(Math.min(256, maxChars));
        StringBuilder drainChunk = (oversizedChunkObserver != null) ? new StringBuilder(256) : null;
        long total = 0L;
        boolean oversized = false;
        boolean pendingCr = false;
        long drainCap = Math.max(maxChars + 1L, maxDrainChars);
        int ch;
        while ((ch = reader.read()) != -1) {
            if (ch == '\n') {
                // Pending '\r' immediately before '\n' is part of CRLF terminator, not payload
                pendingCr = false;
                if (oversized && drainChunk != null && !drainChunk.isEmpty()) {
                    oversizedChunkObserver.accept(drainChunk.toString());
                    drainChunk.setLength(0);
                }
                return new BoundedLine(sb.toString(), oversized, false, total);
            }
            if (pendingCr) {
                // Previous '\r' was a standalone CR in payload, not CRLF
                pendingCr = false;
                total++;
                if (!oversized) {
                    if (sb.length() < maxChars) {
                        sb.append('\r');
                    } else {
                        oversized = true;
                        if (oversizedChunkObserver != null) {
                            oversizedChunkObserver.accept(sb.toString());
                            drainChunk.append('\r');
                        }
                        if (stopOnOverflow) {
                            return new BoundedLine(sb.toString(), true, true, total);
                        }
                    }
                } else {
                    if (drainChunk != null) {
                        drainChunk.append('\r');
                        if (drainChunk.length() >= 256) {
                            oversizedChunkObserver.accept(drainChunk.toString());
                            drainChunk.setLength(0);
                        }
                    }
                    if (total >= drainCap) {
                        if (drainChunk != null && !drainChunk.isEmpty()) {
                            oversizedChunkObserver.accept(drainChunk.toString());
                            drainChunk.setLength(0);
                        }
                        return new BoundedLine(sb.toString(), true, true, total);
                    }
                }
            }
            if (ch == '\r') {
                pendingCr = true;
                continue;
            }
            total++;
            if (!oversized) {
                if (sb.length() < maxChars) {
                    sb.append((char) ch);
                } else {
                    oversized = true;
                    if (oversizedChunkObserver != null) {
                        oversizedChunkObserver.accept(sb.toString());
                        drainChunk.append((char) ch);
                    }
                    if (stopOnOverflow) {
                        return new BoundedLine(sb.toString(), true, true, total);
                    }
                }
            } else {
                if (drainChunk != null) {
                    drainChunk.append((char) ch);
                    if (drainChunk.length() >= 256) {
                        oversizedChunkObserver.accept(drainChunk.toString());
                        drainChunk.setLength(0);
                    }
                }
                if (total >= drainCap) {
                    if (drainChunk != null && !drainChunk.isEmpty()) {
                        oversizedChunkObserver.accept(drainChunk.toString());
                        drainChunk.setLength(0);
                    }
                    return new BoundedLine(sb.toString(), true, true, total);
                }
            }
        }
        if (pendingCr) {
            total++;
            if (!oversized) {
                if (sb.length() < maxChars) {
                    sb.append('\r');
                } else {
                    oversized = true;
                    if (oversizedChunkObserver != null) {
                        oversizedChunkObserver.accept(sb.toString());
                        drainChunk.append('\r');
                    }
                }
            } else if (drainChunk != null) {
                drainChunk.append('\r');
            }
        }
        if (oversized && drainChunk != null && !drainChunk.isEmpty()) {
            oversizedChunkObserver.accept(drainChunk.toString());
            drainChunk.setLength(0);
        }
        if (total == 0L) {
            return null; // EOF
        }
        return new BoundedLine(sb.toString(), oversized, false, total);
    }

    public StdioProxyRunner(ShieldConfig config, List<String> upstreamCommand) {
        this(config, upstreamCommand, DEFAULT_GRACE_SHUTDOWN_MS, DEFAULT_FORCE_SHUTDOWN_MS,
                DEFAULT_MAX_FRAME_CHARS, DEFAULT_MAX_STDERR_LINE_CHARS,
                EvidenceStore.DEFAULT_SEARCH_STEP_BUDGET, EvidenceStore.DEFAULT_SEARCH_TIMEOUT_MS);
    }

    StdioProxyRunner(ShieldConfig config, List<String> upstreamCommand, long graceShutdownMs, long forceShutdownMs) {
        this(config, upstreamCommand, graceShutdownMs, forceShutdownMs,
                DEFAULT_MAX_FRAME_CHARS, DEFAULT_MAX_STDERR_LINE_CHARS,
                EvidenceStore.DEFAULT_SEARCH_STEP_BUDGET, EvidenceStore.DEFAULT_SEARCH_TIMEOUT_MS);
    }

    StdioProxyRunner(ShieldConfig config, List<String> upstreamCommand, long graceShutdownMs, long forceShutdownMs,
                     int maxFrameChars, int maxStderrLineChars) {
        this(config, upstreamCommand, graceShutdownMs, forceShutdownMs,
                maxFrameChars, maxStderrLineChars,
                EvidenceStore.DEFAULT_SEARCH_STEP_BUDGET, EvidenceStore.DEFAULT_SEARCH_TIMEOUT_MS);
    }

    StdioProxyRunner(ShieldConfig config, List<String> upstreamCommand, long graceShutdownMs, long forceShutdownMs,
                     int maxFrameChars, int maxStderrLineChars, long searchStepBudget, long searchTimeoutMs) {
        this(config, upstreamCommand, graceShutdownMs, forceShutdownMs,
                maxFrameChars, maxStderrLineChars, searchStepBudget, searchTimeoutMs,
                DEFAULT_MAX_CONCURRENT_VIRTUAL_TOOLS, null);
    }

    StdioProxyRunner(ShieldConfig config, List<String> upstreamCommand, long graceShutdownMs, long forceShutdownMs,
                     int maxFrameChars, int maxStderrLineChars, long searchStepBudget, long searchTimeoutMs,
                     int maxConcurrentVirtualTools,
                     Consumer<McpProtocolHandler.VirtualToolDispatch> virtualToolExecutionHook) {
        this.config = config;
        this.upstreamCommand = List.copyOf(upstreamCommand);
        this.sessionId = "sess_" + UUID.randomUUID().toString().replace("-", "").substring(0, 12);
        this.upstreamId = String.join(" ", upstreamCommand);
        this.graceShutdownMs = Math.max(50L, graceShutdownMs);
        this.forceShutdownMs = Math.max(50L, forceShutdownMs);
        this.maxFrameChars = Math.max(64, maxFrameChars);
        this.maxStderrLineChars = ShieldConfig.normalizeStderrLineChars(maxStderrLineChars);
        this.searchStepBudget = Math.max(256L, searchStepBudget);
        this.searchTimeoutMs = Math.max(10L, searchTimeoutMs);
        this.maxConcurrentVirtualTools = Math.max(1, maxConcurrentVirtualTools);
        this.virtualToolExecutionHook = virtualToolExecutionHook;
    }

    public int run(InputStream clientIn, OutputStream clientOut, PrintStream proxyErr) throws Exception {
        ProcessBuilder pb = new ProcessBuilder(upstreamCommand);
        pb.redirectErrorStream(false);

        RedactionEngine redactor = new RedactionEngine();
        RedactionEngine.StreamingLineRedactor stderrRedactor = redactor.newStreamingLineRedactor();
        RedactionEngine.StreamingLineRedactor nonJsonStdoutRedactor = redactor.newStreamingLineRedactor();
        EvidenceStore store = new EvidenceStore(
                config.cacheTtlSeconds(), config.cacheMaxBytes(), java.time.Clock.systemUTC(),
                EvidenceStore.DEFAULT_MAX_QUERY_LENGTH, searchStepBudget, searchTimeoutMs
        );
        JvmLogCompressor compressor = new JvmLogCompressor(config.businessPackagePrefixes(), config.maxSummaryBytes());
        StatsLogger stats = new StatsLogger(config.resolveStatsPath());
        McpProtocolHandler handler = new McpProtocolHandler(
                config, redactor, store, compressor, stats, sessionId, upstreamId
        );

        Process upstream = pb.start();
        BufferedWriter clientWriter = new BufferedWriter(new OutputStreamWriter(clientOut, StandardCharsets.UTF_8));
        BufferedWriter upstreamWriter = new BufferedWriter(new OutputStreamWriter(upstream.getOutputStream(), StandardCharsets.UTF_8));
        Object clientWriteLock = new Object();
        Object upstreamWriteLock = new Object();

        CountDownLatch sessionDone = new CountDownLatch(1);
        AtomicBoolean clientEof = new AtomicBoolean(false);
        AtomicBoolean closing = new AtomicBoolean(false);
        AtomicBoolean upstreamOversizedFrame = new AtomicBoolean(false);
        AtomicBoolean clientOversizedFrame = new AtomicBoolean(false);
        ExecutorService virtualToolExecutor = Executors.newFixedThreadPool(
                maxConcurrentVirtualTools, Thread.ofVirtual().name("mcp-shield-vtool-", 0).factory()
        );
        Semaphore virtualToolPermits = new Semaphore(maxConcurrentVirtualTools);
        Object virtualAdmissionLock = new Object();
        Map<String, JsonNode> activeVirtualDispatches = new ConcurrentHashMap<>();

        long stderrDrainCap = Math.max((long) maxStderrLineChars * 16L, 16_384L);

        // 1. Upstream stderr -> Bounded logical-line reader -> Stateful cross-line redactor -> Proxy stderr
        // Oversized stderr lines drop their remainder in O(1) memory until newline (never emitted as separate lines),
        // cleanly recovering the next real line; beyond stderrDrainCap discard without further parsing.
        Thread stderrPump = Thread.ofVirtual().name("mcp-shield-stderr").start(() -> {
            try (BufferedReader errReader = new BufferedReader(
                    new InputStreamReader(upstream.getErrorStream(), StandardCharsets.UTF_8))) {
                while (true) {
                    RedactionEngine.StreamingLineRedactor.OversizedLinePemTracker pemTracker =
                            stderrRedactor.beginOversizedLineScan();
                    BoundedLine bounded = readLineBounded(
                            errReader, maxStderrLineChars, false, stderrDrainCap, pemTracker::acceptChunk
                    );
                    if (bounded == null) {
                        break;
                    }
                    if (bounded.unterminatedOverflow()) {
                        pemTracker.finishLine();
                        proxyErr.println("[upstream-stderr] [REDACTED:UNTERMINATED_OVERSIZED_STDERR_LINE_OMITTED] "
                                + "[truncated unterminated oversized stderr line after "
                                + bounded.totalCharsRead() + " chars; suppressing further stderr]");
                        // Closing the pipe here can break a healthy peer's writes before it replies.
                        errReader.transferTo(java.io.Writer.nullWriter());
                        break;
                    }
                    if (bounded.oversized()) {
                        pemTracker.finishLine();
                        // Oversized line PEM state was already updated chronologically across prefix + discarded tail
                        // in O(1) memory with chunk-split-invariant overlap; emit ONLY a body-free conservative placeholder.
                        proxyErr.println("[upstream-stderr] [REDACTED:OVERSIZED_STDERR_LINE_OMITTED] "
                                + "[truncated oversized stderr line: " + bounded.totalCharsRead() + " chars]");
                    } else {
                        String scrubbed = stderrRedactor.redactStreamLine(bounded.content());
                        proxyErr.println("[upstream-stderr] " + scrubbed);
                    }
                }
            } catch (IOException ignored) {
            }
        });

        // 2. Upstream stdout -> Bounded incremental reader (stop immediately on overflow!) -> ProtocolHandler -> Client stdout
        Thread upstreamOutPump = Thread.ofVirtual().name("mcp-shield-upstream-out").start(() -> {
            try (BufferedReader upReader = new BufferedReader(
                    new InputStreamReader(upstream.getInputStream(), StandardCharsets.UTF_8))) {
                BoundedLine bounded;
                while ((bounded = readLineBounded(upReader, maxFrameChars, true, maxFrameChars + 1L)) != null) {
                    if (bounded.oversized()) {
                        // Stop immediately during read (even without '\n'); fail pending calls cleanly via shutdown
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
                    if (isLengthHeader(line)) {
                        proxyErr.println("[mcp-shield] Unsupported upstream Content-Length framing; expected NDJSON");
                        break;
                    }
                    McpProtocolHandler.Action action = handler.onUpstreamMessage(line);
                    if (action.respondToClient() != null) {
                        writeLine(clientWriter, clientWriteLock, action.respondToClient());
                    } else {
                        String redactedNonJson = nonJsonStdoutRedactor.redactStreamLine(line);
                        if (!line.trim().startsWith("{")) {
                            // Keep only simple INFO event names after streaming redaction.
                            // Arbitrary parse failures can contain unlabeled credentials.
                            String event = redactedNonJson.matches("INFO [a-z][a-zA-Z_]{0,63}")
                                    ? ": " + redactedNonJson : "";
                            proxyErr.println("[mcp-shield] Ignored non-JSON upstream stdout line" + event);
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

        // 3. Client stdin -> Bounded incremental reader (stop immediately on overflow!) -> ProtocolHandler -> Upstream stdin / Concurrent Virtual Tools
        Thread clientInPump = Thread.ofVirtual().name("mcp-shield-client-in").start(() -> {
            try (BufferedReader clientReader = new BufferedReader(
                    new InputStreamReader(clientIn, StandardCharsets.UTF_8))) {
                BoundedLine bounded;
                while (!closing.get() && (bounded = readLineBounded(clientReader, maxFrameChars, true, maxFrameChars + 1L)) != null) {
                    if (bounded.oversized()) {
                        // Stop immediately during read (even without '\n' or EOF); reject and close session deterministically
                        clientOversizedFrame.set(true);
                        proxyErr.println("[mcp-shield] Rejected oversized client frame during read ("
                                + bounded.totalCharsRead() + " > " + maxFrameChars
                                + " chars); closing session cleanly without waiting for newline");
                        String errJson = "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32600,"
                                + "\"message\":\"Client request frame exceeded maximum allowed size ("
                                + maxFrameChars + " chars)\"}}";
                        writeLine(clientWriter, clientWriteLock, errJson);
                        break;
                    }
                    String line = bounded.content();
                    if (line.isBlank()) {
                        continue;
                    }
                    if (isLengthHeader(line)) {
                        safeWriteLine(clientWriter, clientWriteLock,
                                "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32600,"
                                        + "\"message\":\"Unsupported Content-Length framing; expected NDJSON\"}}");
                        break;
                    }
                    if (!upstream.isAlive()) {
                        handler.freezeAdmission();
                        proxyErr.println("[mcp-shield] Upstream process exited unexpectedly (code=" + upstream.exitValue() + ")");
                        McpProtocolHandler.Action rejected = handler.onClientMessage(line);
                        if (rejected.respondToClient() != null) {
                            safeWriteLine(clientWriter, clientWriteLock, rejected.respondToClient());
                        }
                        break;
                    }
                    // Atomic receive-time virtual tool routing (CS-007) sharing unified client-direction
                    // admission freeze, duplicate-ID, and capacity invariants (CS-005/CS-009/CS-010)
                    McpProtocolHandler.VirtualToolAdmission vAdmission;
                    synchronized (virtualAdmissionLock) {
                        vAdmission = handler.admitVirtualToolCall(line);
                        if (vAdmission.isVirtual()) {
                            if (vAdmission.immediateErrorJson() != null) {
                                safeWriteLine(clientWriter, clientWriteLock, vAdmission.immediateErrorJson());
                                if (closing.get() || !handler.isAcceptingClientRequests()) {
                                    break;
                                }
                                continue;
                            }
                            McpProtocolHandler.VirtualToolDispatch dispatch = vAdmission.dispatch();
                            String vKey = dispatch.idNode().isTextual()
                                    ? "s:" + dispatch.idNode().asText()
                                    : "n:" + dispatch.idNode().asText();
                            if (closing.get() || !handler.isAcceptingClientRequests()) {
                                handler.releaseVirtualToolId(dispatch.idNode());
                                safeWriteLine(clientWriter, clientWriteLock,
                                        handler.shuttingDownError(dispatch.idNode()));
                                break;
                            }
                            if (!virtualToolPermits.tryAcquire()) {
                                handler.releaseVirtualToolId(dispatch.idNode());
                                writeLine(clientWriter, clientWriteLock,
                                        handler.virtualToolSaturatedError(dispatch.idNode(), maxConcurrentVirtualTools));
                                continue;
                            }
                            activeVirtualDispatches.put(vKey, dispatch.idNode());
                            virtualToolExecutor.execute(() -> {
                                try {
                                    if (virtualToolExecutionHook != null) {
                                        virtualToolExecutionHook.accept(dispatch);
                                    }
                                    String respJson = handler.executeVirtualTool(dispatch);
                                    if (activeVirtualDispatches.remove(vKey) != null) {
                                        writeLine(clientWriter, clientWriteLock, respJson);
                                    }
                                } catch (IOException ignored) {
                                    activeVirtualDispatches.remove(vKey);
                                } finally {
                                    handler.releaseVirtualToolId(dispatch.idNode());
                                    virtualToolPermits.release();
                                }
                            });
                            continue;
                        }
                    }
                    McpProtocolHandler.Action action = handler.onClientMessage(line);
                    if (action.respondToClient() != null) {
                        writeLine(clientWriter, clientWriteLock, action.respondToClient());
                    }
                    if (action.forwardToUpstream() != null) {
                        try {
                            writeLine(upstreamWriter, upstreamWriteLock, action.forwardToUpstream());
                        } catch (IOException writeErr) {
                            handler.failSinglePendingClientCall(line, "upstream_write_failed")
                                    .ifPresent(err -> safeWriteLine(clientWriter, clientWriteLock, err));
                            break;
                        }
                    }
                }
            } catch (IOException ignored) {
            } finally {
                clientEof.set(true);
                // Signal shutdown BEFORE closing upstreamWriter so a wedged non-consuming upstream
                // never prevents sessionDone from unblocking the bounded shutdown sequence (CS-009).
                sessionDone.countDown();
                try {
                    upstream.getOutputStream().close();
                } catch (IOException ignored) {
                }
            }
        });

        int exitCode = 137;
        AtomicReference<InterruptedException> shutdownInterrupt = new AtomicReference<>();
        try {
            sessionDone.await();
        } catch (InterruptedException ie) {
            shutdownInterrupt.compareAndSet(null, ie);
        } finally {
            // 1. Atomically freeze all new admissions (upstream requests AND virtual tool submissions) before draining (CS-009)
            synchronized (virtualAdmissionLock) {
                closing.set(true);
                handler.freezeAdmission();
                virtualToolExecutor.shutdown();
            }
            clientInPump.interrupt();
            // Close raw upstream stdin stream asynchronously without blocking on upstreamWriteLock,
            // so an alive non-consuming upstream with a full stdin pipe can NEVER deadlock shutdown (CS-009).
            Thread stdinCloser = Thread.ofVirtual().name("mcp-shield-stdin-close").start(() -> {
                try {
                    upstream.getOutputStream().close();
                } catch (IOException ignored) {
                }
            });

            // 2. Wait bounded time for in-flight virtual tool tasks to finish cleanly; fail any remaining
            // already-accepted local tasks with accurate unknown-outcome semantics (never "was not accepted").
            try {
                if (!virtualToolExecutor.awaitTermination(graceShutdownMs, TimeUnit.MILLISECONDS)) {
                    virtualToolExecutor.shutdownNow();
                }
            } catch (InterruptedException ie) {
                virtualToolExecutor.shutdownNow();
                shutdownInterrupt.compareAndSet(null, ie);
            }
            for (String vKey : new ArrayList<>(activeVirtualDispatches.keySet())) {
                JsonNode pendingVId = activeVirtualDispatches.remove(vKey);
                if (pendingVId != null) {
                    handler.releaseVirtualToolId(pendingVId);
                    safeWriteLine(clientWriter, clientWriteLock, handler.acceptedVirtualToolAbortedError(pendingVId));
                }
            }

            // 3. Bounded upstream shutdown: complete direct-child termination even if interrupted (CS-020)
            exitCode = stopUpstream(upstream, proxyErr, shutdownInterrupt);
            joinBoundedUninterruptibly(stdinCloser, 200L, shutdownInterrupt);
            joinBoundedUninterruptibly(clientInPump, 200L, shutdownInterrupt);

            // 4. Wait bounded time for stdout/stderr pumps to finish draining even if interrupted (CS-020)
            joinBoundedUninterruptibly(upstreamOutPump, graceShutdownMs, shutdownInterrupt);
            joinBoundedUninterruptibly(stderrPump, graceShutdownMs, shutdownInterrupt);

            // 5. Atomically emit exact-once JSON-RPC errors for any still-pending client calls (never auto-retry)
            String reason = upstreamOversizedFrame.get()
                    ? "upstream_frame_exceeded_limit=" + maxFrameChars
                    : (clientOversizedFrame.get()
                        ? "client_frame_exceeded_limit=" + maxFrameChars
                        : "exitCode=" + exitCode);
            List<String> pendingErrors = handler.failAllPendingClientCalls(reason);
            for (String errJson : pendingErrors) {
                safeWriteLine(clientWriter, clientWriteLock, errJson);
            }

            store.clearSession(sessionId);
        }
        InterruptedException pendingInterrupt = shutdownInterrupt.get();
        if (pendingInterrupt != null) {
            Thread.currentThread().interrupt();
            throw pendingInterrupt;
        }
        return exitCode;
    }

    // Never interpret the body of an unsupported envelope as a separate NDJSON request.
    private static boolean isLengthHeader(String line) {
        return line.stripLeading().regionMatches(true, 0, "Content-Length:", 0, "Content-Length:".length());
    }

    private int stopUpstream(Process upstream, PrintStream proxyErr, AtomicReference<InterruptedException> shutdownInterrupt) {
        // Process.destroy() may close streams synchronously behind a blocked writer.
        ProcessHandle child = upstream.toHandle();
        try {
            if (!upstream.waitFor(graceShutdownMs, TimeUnit.MILLISECONDS)) {
                proxyErr.println("[mcp-shield] Upstream did not exit within " + graceShutdownMs + "ms; sending destroy()");
                child.destroy();
                if (!upstream.waitFor(forceShutdownMs, TimeUnit.MILLISECONDS)) {
                    proxyErr.println("[mcp-shield] Upstream ignored destroy(); sending destroyForcibly()");
                    child.destroyForcibly();
                    waitForBoundedUninterruptibly(upstream, forceShutdownMs, shutdownInterrupt);
                }
            }
            return upstream.isAlive() ? 137 : upstream.exitValue();
        } catch (InterruptedException interrupted) {
            shutdownInterrupt.compareAndSet(null, interrupted);
            child.destroyForcibly();
            waitForBoundedUninterruptibly(upstream, forceShutdownMs, shutdownInterrupt);
            return upstream.isAlive() ? 137 : upstream.exitValue();
        }
    }

    private static void waitForBoundedUninterruptibly(
            Process process,
            long timeoutMs,
            AtomicReference<InterruptedException> shutdownInterrupt
    ) {
        long deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(Math.max(1L, timeoutMs));
        while (process.isAlive()) {
            long remainingNanos = deadlineNanos - System.nanoTime();
            if (remainingNanos <= 0L) {
                return;
            }
            try {
                if (process.waitFor(remainingNanos, TimeUnit.NANOSECONDS)) {
                    return;
                }
            } catch (InterruptedException ie) {
                shutdownInterrupt.compareAndSet(null, ie);
            }
        }
    }

    private static void joinBoundedUninterruptibly(
            Thread thread,
            long timeoutMs,
            AtomicReference<InterruptedException> shutdownInterrupt
    ) {
        long deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(Math.max(1L, timeoutMs));
        while (thread.isAlive()) {
            long remainingNanos = deadlineNanos - System.nanoTime();
            if (remainingNanos <= 0L) {
                return;
            }
            long waitMs = Math.max(1L, TimeUnit.NANOSECONDS.toMillis(remainingNanos));
            try {
                thread.join(waitMs);
            } catch (InterruptedException ie) {
                shutdownInterrupt.compareAndSet(null, ie);
            }
        }
    }

    private static void safeWriteLine(BufferedWriter writer, Object lock, String json) {
        try {
            writeLine(writer, lock, json);
        } catch (IOException ignored) {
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
