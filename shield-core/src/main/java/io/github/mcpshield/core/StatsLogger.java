package io.github.mcpshield.core;

import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Privacy-safe metrics logger.
 * Records ONLY numeric counts, timestamps, tool names, and event enums.
 * NEVER logs request arguments, response bodies, or credentials.
 */
public final class StatsLogger {

    public record Event(
            String timestamp,
            String sessionId,
            String protocol,
            String tool,
            String action,
            int rawBytes,
            int outBytes,
            int estRawTokens,
            int estOutTokens,
            int redactions,
            long latencyMs
    ) {}

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private final Path logPath;

    public StatsLogger(Path logPath) {
        this.logPath = logPath;
    }

    public static int estimateTokens(String text) {
        if (text == null || text.isEmpty()) {
            return 0;
        }
        // Conservative approximation: ~4 chars per token for mixed code/log text
        return Math.max(1, (text.length() + 3) / 4);
    }

    public synchronized void record(String sessionId, String protocol, String tool, String action,
                                    int rawBytes, int outBytes, int estRawTokens, int estOutTokens,
                                    int redactions, long latencyMs) {
        if (logPath == null) {
            return;
        }
        try {
            Path parent = logPath.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("timestamp", Instant.now().toString());
            row.put("sessionId", sessionId);
            row.put("protocol", protocol);
            row.put("tool", tool);
            row.put("action", action);
            row.put("rawBytes", rawBytes);
            row.put("outBytes", outBytes);
            row.put("estRawTokens", estRawTokens);
            row.put("estOutTokens", estOutTokens);
            row.put("redactions", redactions);
            row.put("latencyMs", latencyMs);
            String line = MAPPER.writeValueAsString(row) + "\n";
            Files.writeString(logPath, line, StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (IOException ignored) {
            // Metrics logging must never break proxy data plane
        }
    }
}
