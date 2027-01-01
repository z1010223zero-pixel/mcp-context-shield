package io.github.mcpshield.core;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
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
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                Files.newInputStream(path), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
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
                redactions += row.get("redactions").intValue();
                rawTok += row.get("estRawTokens").intValue();
                outTok += row.get("estOutTokens").intValue();
            }
        }
        return new Totals(calls, compressed, denied, redactions, rawTok, outTok);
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
        return Math.max(1, (text.length() + 3) / 4);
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
            row.put("rawBytes", rawBytes);
            row.put("outBytes", outBytes);
            row.put("estRawTokens", estRawTokens);
            row.put("estOutTokens", estOutTokens);
            row.put("redactions", redactions);
            row.put("latencyMs", latencyMs);
            String line = MAPPER.writeValueAsString(row) + "\n";
            synchronized (APPEND_LOCK) {
                Files.writeString(logPath, line, StandardCharsets.UTF_8,
                        StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            }
        } catch (IOException ignored) {
            // Metrics logging must never break proxy data plane
        }
    }
}
