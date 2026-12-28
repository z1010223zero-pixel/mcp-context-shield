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
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/**
 * Single-upstream stdio proxy powered by Java 21 Virtual Threads.
 * Enforces egress redaction on upstream stdout AND upstream stderr.
 */
public final class StdioProxyRunner {

    private static final int MAX_LINE_CHARS = 8 * 1024 * 1024; // 8 MiB safety guard

    private final ShieldConfig config;
    private final List<String> upstreamCommand;
    private final String sessionId;
    private final String upstreamId;

    public StdioProxyRunner(ShieldConfig config, List<String> upstreamCommand) {
        this.config = config;
        this.upstreamCommand = List.copyOf(upstreamCommand);
        this.sessionId = "sess_" + UUID.randomUUID().toString().replace("-", "").substring(0, 12);
        this.upstreamId = String.join(" ", upstreamCommand);
    }

    public int run(InputStream clientIn, OutputStream clientOut, PrintStream proxyErr) throws Exception {
        ProcessBuilder pb = new ProcessBuilder(upstreamCommand);
        pb.redirectErrorStream(false);
        Process upstream = pb.start();

        RedactionEngine redactor = new RedactionEngine();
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

        try (ExecutorService exec = Executors.newVirtualThreadPerTaskExecutor()) {
            // 1. Upstream stderr -> Redacted -> Proxy stderr
            Future<?> stderrPump = exec.submit(() -> {
                try (BufferedReader errReader = new BufferedReader(
                        new InputStreamReader(upstream.getErrorStream(), StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = errReader.readLine()) != null) {
                        proxyErr.println("[upstream-stderr] " + redactor.redactLine(line));
                    }
                } catch (IOException ignored) {
                }
            });

            // 2. Upstream stdout -> ProtocolHandler -> Client stdout
            Future<?> upstreamOutPump = exec.submit(() -> {
                try (BufferedReader upReader = new BufferedReader(
                        new InputStreamReader(upstream.getInputStream(), StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = upReader.readLine()) != null) {
                        if (line.isBlank()) {
                            continue;
                        }
                        if (line.length() > MAX_LINE_CHARS) {
                            proxyErr.println("[mcp-shield] Dropped oversized upstream frame (" + line.length() + " chars)");
                            continue;
                        }
                        McpProtocolHandler.Action action = handler.onUpstreamMessage(line);
                        if (action.respondToClient() != null) {
                            writeLine(clientWriter, clientWriteLock, action.respondToClient());
                        } else if (!line.trim().startsWith("{")) {
                            proxyErr.println("[mcp-shield] Ignored non-JSON upstream stdout line: "
                                    + redactor.redactLine(line.length() > 160 ? line.substring(0, 160) + "..." : line));
                        }
                    }
                } catch (IOException ignored) {
                }
            });

            // 3. Client stdin -> ProtocolHandler -> Upstream stdin (or local virtual tool -> Client stdout)
            try (BufferedReader clientReader = new BufferedReader(
                    new InputStreamReader(clientIn, StandardCharsets.UTF_8))) {
                String line;
                while ((line = clientReader.readLine()) != null) {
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
            } finally {
                try {
                    upstreamWriter.close();
                } catch (IOException ignored) {
                }
                int exitCode = upstream.waitFor();
                upstreamOutPump.get();
                stderrPump.get();
                store.clearSession(sessionId);
                return exitCode;
            }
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
