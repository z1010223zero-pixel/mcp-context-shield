package io.github.mcpshield.core;

import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import org.yaml.snakeyaml.error.YAMLException;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Immutable configuration for MCP Context Shield v0.1.
 * Explicitly separates execution policy from compression policy and bounds summary output size.
 */
public record ShieldConfig(
        boolean strictMode,
        boolean failClosedOnUnsupportedContent,
        int thresholdBytes,
        Set<String> executeAllowlist,
        Set<String> executeDenylist,
        Set<String> compressAllowlist,
        String virtualToolPrefix,
        long cacheTtlSeconds,
        long cacheMaxBytes,
        List<String> businessPackagePrefixes,
        String statsLogPath,
        int maxSummaryBytes
) {
    public static final int DEFAULT_MAX_SUMMARY_BYTES = JvmLogCompressor.DEFAULT_MAX_SUMMARY_BYTES;
    private static final int MAX_YAML_BYTES = 1024 * 1024;

    // Keep the runner's minimum and leave room for its 16x drain limit.
    public static int normalizeStderrLineChars(int chars) {
        return Math.clamp(chars, 64, Integer.MAX_VALUE / 16);
    }

    public ShieldConfig {
        thresholdBytes = Math.max(0, thresholdBytes);
        // Bound seconds before EvidenceStore adds the TTL to the current Instant.
        if (cacheTtlSeconds > Long.MAX_VALUE / 1000) {
            throw new IllegalArgumentException("cacheTtlSeconds exceeds millisecond range");
        }
        cacheTtlSeconds = Math.max(1, cacheTtlSeconds);
        cacheMaxBytes = Math.max(1024, cacheMaxBytes);
        maxSummaryBytes = Math.max(JvmLogCompressor.MIN_SUMMARY_BYTES, maxSummaryBytes);
    }

    public ShieldConfig(
            boolean strictMode,
            boolean failClosedOnUnsupportedContent,
            int thresholdBytes,
            Set<String> executeAllowlist,
            Set<String> executeDenylist,
            Set<String> compressAllowlist,
            String virtualToolPrefix,
            long cacheTtlSeconds,
            long cacheMaxBytes,
            List<String> businessPackagePrefixes,
            String statsLogPath
    ) {
        this(
                strictMode, failClosedOnUnsupportedContent, thresholdBytes,
                executeAllowlist, executeDenylist, compressAllowlist,
                virtualToolPrefix, cacheTtlSeconds, cacheMaxBytes,
                businessPackagePrefixes, statsLogPath, DEFAULT_MAX_SUMMARY_BYTES
        );
    }

    public static ShieldConfig defaults() {
        return new ShieldConfig(
                true,
                false,
                4096,
                Set.of(),
                Set.of(),
                Set.of(),
                "shield_",
                900L,
                16L * 1024 * 1024,
                List.of("com.erp.", "com.company.", "io.github."),
                null,
                DEFAULT_MAX_SUMMARY_BYTES
        );
    }

    public boolean isExecutionAllowed(String toolName) {
        if (toolName == null || toolName.isBlank()) {
            return false;
        }
        if (executeDenylist.contains(toolName)) {
            return false;
        }
        if (!executeAllowlist.isEmpty()) {
            return executeAllowlist.contains(toolName);
        }
        return true;
    }

    public boolean isCompressionAllowed(String toolName) {
        if (toolName == null || toolName.isBlank()) {
            return false;
        }
        return compressAllowlist.contains(toolName);
    }

    /**
     * Resolves statsLogPath, expanding a leading "~/" to user.home so example configs work cleanly.
     */
    public Path resolveStatsPath() {
        return expandUserHome(statsLogPath);
    }

    public static Path expandUserHome(String rawPath) {
        if (rawPath == null || rawPath.isBlank()) {
            return null;
        }
        String trimmed = rawPath.trim();
        if (trimmed.equals("~")) {
            return Path.of(System.getProperty("user.home"));
        }
        if (trimmed.startsWith("~/") || trimmed.startsWith("~\\")) {
            return Path.of(System.getProperty("user.home"), trimmed.substring(2));
        }
        return Path.of(trimmed);
    }

    public static ShieldConfig loadYaml(Path path) throws IOException {
        LoaderOptions options = new LoaderOptions();
        options.setAllowDuplicateKeys(false);
        Yaml yaml = new Yaml(new SafeConstructor(options));
        byte[] bytes;
        try (InputStream in = Files.newInputStream(path)) {
            bytes = in.readNBytes(MAX_YAML_BYTES + 1);
        } catch (IOException | SecurityException e) {
            // Filesystem exceptions include the caller's path. Keep validation errors separate.
            throw new IOException("Cannot read configuration");
        }
        try {
            if (bytes.length > MAX_YAML_BYTES) {
                throw new IOException("Configuration exceeds 1 MiB");
            }
            Object root = yaml.load(new ByteArrayInputStream(bytes));
            if (root == null) {
                return defaults();
            }
            if (!(root instanceof Map<?, ?> map)) {
                throw new IOException("Expected a YAML mapping");
            }
            for (Object key : map.keySet()) {
                if (!(key instanceof String name) || !FIELDS.contains(name)) {
                    throw new IOException("Unknown configuration field");
                }
            }
            ShieldConfig d = defaults();
            boolean strictMode = boolVal(map, "strictMode", d.strictMode());
            boolean failClosed = boolVal(map, "failClosedOnUnsupportedContent", d.failClosedOnUnsupportedContent());
            int thresholdBytes = intVal(map, "thresholdBytes", d.thresholdBytes());
            Set<String> execAllow = setVal(map, "executeAllowlist", d.executeAllowlist());
            Set<String> execDeny = setVal(map, "executeDenylist", d.executeDenylist());
            Set<String> compAllow = setVal(map, "compressAllowlist", d.compressAllowlist());
            String prefix = strVal(map, "virtualToolPrefix", d.virtualToolPrefix());
            long ttl = longVal(map, "cacheTtlSeconds", d.cacheTtlSeconds());
            long maxBytes = longVal(map, "cacheMaxBytes", d.cacheMaxBytes());
            List<String> bizPrefixes = listVal(map, "businessPackagePrefixes", d.businessPackagePrefixes());
            String statsPath = map.get("statsLogPath") == null ? null : strVal(map, "statsLogPath", null);
            int maxSummaryBytes = intVal(map, "maxSummaryBytes", d.maxSummaryBytes());
            return new ShieldConfig(
                    strictMode, failClosed, thresholdBytes,
                    execAllow, execDeny, compAllow,
                    prefix, ttl, maxBytes, bizPrefixes, statsPath, maxSummaryBytes
            );
        } catch (YAMLException | IllegalArgumentException e) {
            // Parser messages can include source lines containing credentials.
            throw new IOException("Invalid YAML or configuration value");
        }
    }

    private static final Set<String> FIELDS = Set.of(
            "strictMode", "failClosedOnUnsupportedContent", "thresholdBytes", "executeAllowlist",
            "executeDenylist", "compressAllowlist", "virtualToolPrefix", "cacheTtlSeconds",
            "cacheMaxBytes", "businessPackagePrefixes", "statsLogPath", "maxSummaryBytes");

    private static boolean boolVal(Map<?, ?> m, String k, boolean def) throws IOException {
        if (!m.containsKey(k)) return def;
        if (m.get(k) instanceof Boolean b) return b;
        throw new IOException("Expected boolean for " + k);
    }

    private static int intVal(Map<?, ?> m, String k, int def) throws IOException {
        long value = longVal(m, k, def);
        if (value < Integer.MIN_VALUE || value > Integer.MAX_VALUE) {
            throw new IOException("Out of range: " + k);
        }
        return (int) value;
    }

    private static long longVal(Map<?, ?> m, String k, long def) throws IOException {
        if (!m.containsKey(k)) return def;
        Object v = m.get(k);
        if (v instanceof Integer i) return i;
        if (v instanceof Long l) return l;
        throw new IOException("Expected an in-range integer for " + k);
    }

    private static String strVal(Map<?, ?> m, String k, String def) throws IOException {
        if (!m.containsKey(k)) return def;
        if (m.get(k) instanceof String s) return s;
        throw new IOException("Expected string for " + k);
    }

    private static Set<String> setVal(Map<?, ?> m, String k, Set<String> def) throws IOException {
        if (!m.containsKey(k)) return def;
        Set<String> out = new LinkedHashSet<>();
        for (String name : listVal(m, k, List.of())) {
            // Check syntax only. Execution and compression still require exact matches.
            if (!k.equals("executeDenylist")) {
                try {
                    Pattern.compile(name);
                } catch (PatternSyntaxException e) {
                    throw new IOException("Invalid pattern in " + k);
                }
            }
            out.add(name);
        }
        return Collections.unmodifiableSet(out);
    }

    private static List<String> listVal(Map<?, ?> m, String k, List<String> def) throws IOException {
        if (!m.containsKey(k)) return def;
        if (!(m.get(k) instanceof List<?> list)
                || list.stream().anyMatch(item -> !(item instanceof String s) || s.isBlank())) {
            throw new IOException("Expected nonblank strings for " + k);
        }
        return list.stream().map(String.class::cast).toList();
    }
}
