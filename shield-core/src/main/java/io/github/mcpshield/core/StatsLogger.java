package io.github.mcpshield.core;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Privacy-safe metrics logger.
 * Records ONLY numeric counts, generated timestamps, and allowlisted actions.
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

    private static final ObjectMapper MAPPER = new ObjectMapper()
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .enable(DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY);
    private static final Object APPEND_LOCK = new Object();
    private static final int MAX_ROW_BYTES = 64 * 1024;
    private static final Set<String> ACTIONS = allowedActions();

    private static Set<String> allowedActions() {
        Set<String> actions = new HashSet<>(Set.of(
                "COMPRESSED", "COMPRESSED_OVER_CAPACITY", "EXECUTION_DENIED", "PENDING_CAPACITY_REJECTED",
                "VIRTUAL_TOOL_SATURATED", "UPSTREAM_ERROR", "UPSTREAM_WRITE_FAILED", "UPSTREAM_EXITED_PENDING",
                "PASSTHROUGH_NON_COMPLETED", "PASSTHROUGH_BELOW_THRESHOLD", "VIRTUAL_READ_CHUNK", "VIRTUAL_SEARCH"));
        for (EvidenceStore.Status status : EvidenceStore.Status.values()) {
            actions.add("READ_DENIED_" + status.name());
            actions.add("SEARCH_DENIED_" + status.name());
        }
        for (String reason : List.of("TOOL_NOT_IN_COMPRESS_ALLOWLIST", "TOOL_DECLARATION_UNOBSERVED",
                "DECLARED_OUTPUT_SCHEMA", "CATALOG_GENERATION_MISMATCH", "IS_ERROR_RESULT",
                "HAS_STRUCTURED_CONTENT", "RESULT_HAS_EXTRA_METADATA", "NOT_SINGLE_CONTENT_ITEM",
                "CONTENT_ITEM_NOT_OBJECT", "NOT_PLAIN_TEXT", "TEXT_ITEM_HAS_EXTRA_METADATA")) {
            actions.add("STRICT_REJECT_" + reason);
            actions.add("PASSTHROUGH_" + reason);
        }
        return Set.copyOf(actions);
    }

    public record Totals(long calls, long compressed, long denied, long redactions, long rawTok, long outTok) {}

    public static Totals aggregate(Path path) throws IOException {
        long calls = 0, compressed = 0, denied = 0, redactions = 0, rawTok = 0, outTok = 0;
        try (var reader = new BufferedInputStream(Files.newInputStream(path))) {
            byte[] buffer = new byte[MAX_ROW_BYTES];
            String line;
            while ((line = readRow(reader, buffer)) != null) {
                if (line.isBlank()) continue;
                JsonNode row;
                try {
                    row = MAPPER.readTree(line);
                } catch (JsonProcessingException ignored) {
                    continue; // One damaged or in-flight row must not hide later events.
                }
                if (!row.path("action").isTextual() || row.path("action").asText().isBlank()
                        || !isCount(row.path("redactions")) || !isCount(row.path("estRawTokens"))
                        || !isCount(row.path("estOutTokens"))) continue;
                String action = row.path("action").asText();
                calls++;
                if (action.startsWith("COMPRESSED")) compressed++;
                else if (action.contains("DENIED") || action.contains("REJECT")) denied++;
                redactions = saturatingAdd(redactions, row.get("redactions").intValue());
                rawTok = saturatingAdd(rawTok, row.get("estRawTokens").intValue());
                outTok = saturatingAdd(outTok, row.get("estOutTokens").intValue());
            }
        }
        return new Totals(calls, compressed, denied, redactions, rawTok, outTok);
    }

    private static long saturatingAdd(long a, int b) {
        if (b <= 0) return a;
        return a > Long.MAX_VALUE - b ? Long.MAX_VALUE : a + b;
    }

    private static String readRow(InputStream in, byte[] buffer) throws IOException {
        int length = 0;
        boolean oversized = false;
        int b;
        while ((b = in.read()) != -1 && b != '\n' && b != '\r') {
            // Keep draining oversized rows so a suffix cannot become a separate event.
            if (length < buffer.length) buffer[length++] = (byte) b;
            else oversized = true;
        }
        if (oversized) return "";
        if (b == -1 && length == 0) return null;
        try {
            return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(buffer, 0, length)).toString();
        } catch (CharacterCodingException ignored) {
            return ""; // Replacement characters could turn a damaged row into a valid event.
        }
    }

    private static boolean isCount(JsonNode node) {
        return node.isIntegralNumber() && node.canConvertToInt() && node.intValue() >= 0;
    }

    private final Path logPath;

    public StatsLogger(Path logPath) {
        this.logPath = logPath;
    }

    public static int estimateTokens(String text) {
        if (text == null || text.isEmpty()) {
            return 0;
        }
        // Conservative approximation: ~4 chars per token for mixed code/log text
        return 1 + (text.length() - 1) / 4;
    }

    // Caller-supplied identifiers are intentionally ignored, even when previously redacted.
    public void record(String sessionId, String protocol, String tool, String action,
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
            row.put("action", action != null && ACTIONS.contains(action) ? action : "OTHER");
            row.put("rawBytes", Math.max(0, rawBytes));
            row.put("outBytes", Math.max(0, outBytes));
            row.put("estRawTokens", Math.max(0, estRawTokens));
            row.put("estOutTokens", Math.max(0, estOutTokens));
            row.put("redactions", Math.max(0, redactions));
            row.put("latencyMs", Math.max(0L, latencyMs));
            String line = MAPPER.writeValueAsString(row) + "\n";
            synchronized (APPEND_LOCK) {
                // Separate the new event from a partial write left by a crash.
                if (needsSeparator(logPath)) line = "\n" + line;
                Files.writeString(logPath, line, StandardCharsets.UTF_8,
                        StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            }
        } catch (IOException ignored) {
            // Metrics logging must never break proxy data plane
        }
    }

    private static boolean needsSeparator(Path path) {
        if (Files.notExists(path)) return false;
        try (var channel = Files.newByteChannel(path)) {
            long size = channel.size();
            if (size == 0) return false;
            ByteBuffer last = ByteBuffer.allocate(1);
            return channel.position(size - 1).read(last) != 1 || last.get(0) != '\n';
        } catch (IOException ignored) {
            // Append-only permissions may prevent inspecting the tail.
            return true;
        }
    }
}
