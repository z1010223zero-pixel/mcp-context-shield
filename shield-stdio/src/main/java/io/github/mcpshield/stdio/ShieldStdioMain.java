package io.github.mcpshield.stdio;

import io.github.mcpshield.core.ShieldConfig;
import io.github.mcpshield.core.StatsLogger;

import java.io.IOException;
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
        if (args.length > 0 && ("--help".equals(args[0]) || "-h".equals(args[0]))) {
            printUsage();
            return;
        }
        if (args.length > 0 && "stats".equals(args[0])) {
            Path statsPath = Path.of(System.getProperty("user.home"), ".mcp-context-shield", "stats.jsonl");
            for (int i = 1; i < args.length; i++) {
                if ("--stats-log".equals(args[i]) && i + 1 < args.length) {
                    statsPath = ShieldConfig.expandUserHome(args[++i]);
                }
            }
            System.out.print(formatStats(statsPath));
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

        ShieldConfig cfg;
        try {
            cfg = configPath != null ? ShieldConfig.loadYaml(configPath) : ShieldConfig.defaults();
        } catch (IOException e) {
            System.err.println("Cannot load configuration: " + e.getMessage());
            System.exit(2);
            return;
        }
        if (statsOverride != null) {
            cfg = new ShieldConfig(
                    cfg.strictMode(), cfg.failClosedOnUnsupportedContent(), cfg.thresholdBytes(),
                    cfg.executeAllowlist(), cfg.executeDenylist(), cfg.compressAllowlist(),
                    cfg.virtualToolPrefix(), cfg.cacheTtlSeconds(), cfg.cacheMaxBytes(),
                    cfg.businessPackagePrefixes(), statsOverride, cfg.maxSummaryBytes()
            );
        }

        StdioProxyRunner runner = new StdioProxyRunner(cfg, upstreamCmd);
        int exitCode = runner.run(System.in, System.out, System.err);
        System.exit(exitCode);
    }

    static String formatStats(Path statsPath) throws Exception {
        if (statsPath == null || !Files.exists(statsPath)) {
            return "No stats file found at: " + statsPath + System.lineSeparator();
        }
        StatsLogger.Totals totals = StatsLogger.aggregate(statsPath);
        return String.join(System.lineSeparator(),
                "=== MCP Context Shield Stats ===",
                "Events recorded : " + totals.calls(),
                "Compressed calls: " + totals.compressed(),
                "Policy rejects  : " + totals.denied(),
                "Redactions      : " + totals.redactions(),
                "Est. raw tokens : " + totals.rawTok(),
                "Est. out tokens : " + totals.outTok()
        ) + System.lineSeparator();
    }

    private static void printUsage() {
        System.err.println("Usage:");
        System.err.println("  mcp-context-shield [--config shield.yaml] [--stats-log stats.jsonl] -- <upstream-cmd> [args...]");
        System.err.println("  mcp-context-shield stats [--stats-log stats.jsonl]");
    }
}
