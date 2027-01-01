package io.github.mcpshield.core;

import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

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

    public ShieldConfig {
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

    @SuppressWarnings("unchecked")
    public static ShieldConfig loadYaml(Path path) throws IOException {
        Yaml yaml = new Yaml(new SafeConstructor(new LoaderOptions()));
        try (InputStream in = Files.newInputStream(path)) {
            Map<String, Object> map = yaml.load(in);
            if (map == null) {
                return defaults();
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
            String statsPath = strVal(map, "statsLogPath", d.statsLogPath());
            int maxSummaryBytes = intVal(map, "maxSummaryBytes", d.maxSummaryBytes());
            return new ShieldConfig(
                    strictMode, failClosed, thresholdBytes,
                    execAllow, execDeny, compAllow,
                    prefix, ttl, maxBytes, bizPrefixes, statsPath, maxSummaryBytes
            );
        }
    }

    private static boolean boolVal(Map<String, Object> m, String k, boolean def) {
        Object v = m.get(k);
        return v instanceof Boolean b ? b : def;
    }

    private static int intVal(Map<String, Object> m, String k, int def) {
        Object v = m.get(k);
        return v instanceof Number n ? n.intValue() : def;
    }

    private static long longVal(Map<String, Object> m, String k, long def) {
        Object v = m.get(k);
        return v instanceof Number n ? n.longValue() : def;
    }

    private static String strVal(Map<String, Object> m, String k, String def) {
        Object v = m.get(k);
        return v instanceof String s ? s : def;
    }

    private static Set<String> setVal(Map<String, Object> m, String k, Set<String> def) {
        Object v = m.get(k);
        if (v instanceof List<?> list) {
            Set<String> out = new LinkedHashSet<>();
            for (Object item : list) {
                if (item != null) {
                    out.add(item.toString());
                }
            }
            return Collections.unmodifiableSet(out);
        }
        return def;
    }

    private static List<String> listVal(Map<String, Object> m, String k, List<String> def) {
        Object v = m.get(k);
        if (v instanceof List<?> list) {
            return list.stream().filter(java.util.Objects::nonNull).map(Object::toString).toList();
        }
        return def;
    }
}
