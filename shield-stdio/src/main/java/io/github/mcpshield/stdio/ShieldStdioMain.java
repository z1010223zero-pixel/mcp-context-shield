package io.github.mcpshield.stdio;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.mcpshield.core.ShieldConfig;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * CLI entrypoint for MCP Context Shield v0.1 (stdio single-upstream prototype).
 * Usage:
 *   java -jar shield-stdio.jar [--config shield.yaml] [--stats-log stats.jsonl] -- <upstream-cmd> [args...]
 *   java -jar shield-stdio.jar stats [--stats-log stats.jsonl]
 */
public final class ShieldStdioMain {

    public static void main(String[] args) throws Exception {
        if (args.length > 0 && "stats".equals(args[0])) {
            Path statsPath = Path.of(System.getProperty("user.home"), ".mcp-context-shield", "stats.jsonl");
            for (int i = 1; i < args.length; i++) {
                if ("--stats-log".equals(args[i]) && i + 1 < args.length) {
                    statsPath = Path.of(args[++i]);
                }
            }
            printStats(statsPath);
            return;
        }

        Path configPath = null;
        String statsOverride = null;
        List<String> upstreamCmd = new ArrayList<>();
        boolean afterSeparator = false;

        for (int i = 0; i < args.length; i++) {
            if (!afterSeparator) {
                if ("--".equals(args[i])) {
                    afterSeparator = true;
                } else if ("--config".equals(args[i]) && i + 1 < args.length) {
                    configPath = Path.of(args[++i]);
                } else if ("--stats-log".equals(args[i]) && i + 1 < args.length) {
                    statsOverride = args[++i];
                } else {
                    System.err.println("Unknown option before '--': " + args[i]);
                    printUsage();
                    System.exit(2);
                }
            } else {
                upstreamCmd.add(args[i]);
            }
        }

        if (upstreamCmd.isEmpty()) {
            printUsage();
            System.exit(2);
        }

        ShieldConfig cfg = configPath != null ? ShieldConfig.loadYaml(configPath) : ShieldConfig.defaults();
        if (statsOverride != null) {
            cfg = new ShieldConfig(
                    cfg.strictMode(), cfg.failClosedOnUnsupportedContent(), cfg.thresholdBytes(),
                    cfg.executeAllowlist(), cfg.executeDenylist(), cfg.compressAllowlist(),
                    cfg.virtualToolPrefix(), cfg.cacheTtlSeconds(), cfg.cacheMaxBytes(),
                    cfg.businessPackagePrefixes(), statsOverride
            );
        }

        StdioProxyRunner runner = new StdioProxyRunner(cfg, upstreamCmd);
        int exitCode = runner.run(System.in, System.out, System.err);
        System.exit(exitCode);
    }

    private static void printStats(Path statsPath) throws Exception {
        if (!Files.exists(statsPath)) {
            System.out.println("No stats file found at: " + statsPath);
            return;
        }
        ObjectMapper mapper = new ObjectMapper();
        long calls = 0, compressed = 0, denied = 0, redactions = 0;
        long rawTok = 0, outTok = 0;
        for (String line : Files.readAllLines(statsPath)) {
            if (line.isBlank()) {
                continue;
            }
            JsonNode n = mapper.readTree(line);
            calls++;
            String action = n.path("action").asText("");
            if ("COMPRESSED".equals(action)) {
                compressed++;
            } else if (action.contains("DENIED") || action.contains("REJECT")) {
                denied++;
            }
            redactions += n.path("redactions").asLong(0);
            rawTok += n.path("estRawTokens").asLong(0);
            outTok += n.path("estOutTokens").asLong(0);
        }
        System.out.println("=== MCP Context Shield Stats ===");
        System.out.println("Events recorded : " + calls);
        System.out.println("Compressed calls: " + compressed);
        System.out.println("Policy rejects  : " + denied);
        System.out.println("Redactions      : " + redactions);
        System.out.println("Est. raw tokens : " + rawTok);
        System.out.println("Est. out tokens : " + outTok);
    }

    private static void printUsage() {
        System.err.println("Usage:");
        System.err.println("  mcp-context-shield [--config shield.yaml] [--stats-log stats.jsonl] -- <upstream-cmd> [args...]");
        System.err.println("  mcp-context-shield stats [--stats-log stats.jsonl]");
    }
}
