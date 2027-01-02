package io.github.mcpshield.stdio;

import io.github.mcpshield.core.RedactionEngine;
import io.github.mcpshield.core.ShieldConfig;
import io.github.mcpshield.core.StatsLogger;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;

/**
 * CLI entrypoint for MCP Context Shield v0.1 (stdio single-upstream prototype).
 * Usage:
 *   java -jar shield-stdio.jar [--config shield.yaml] [--stats-log stats.jsonl] -- <upstream-cmd> [args...]
 *   java -jar shield-stdio.jar stats [--stats-log stats.jsonl]
 */
public final class ShieldStdioMain {

    public static void main(String[] args) throws Exception {
        try {
            run(args);
        } catch (InvalidPathException e) {
            System.err.println("Invalid file path");
            System.exit(2);
        } catch (IOException e) {
            // IO exceptions may include paths or the upstream command.
            System.err.println("Cannot open file or start upstream");
            System.exit(2);
        }
    }

    private static void run(String[] args) throws Exception {
        if (args.length > 0 && "--version".equals(args[0])) {
            Properties build = new Properties();
            try (var in = ShieldStdioMain.class.getResourceAsStream(
                    "/META-INF/maven/io.github.mcpshield/shield-stdio/pom.properties")) {
                if (in != null) build.load(in);
            }
            System.out.println("mcp-context-shield " + build.getProperty("version", "dev"));
            return;
        }
        if (args.length > 0 && ("--help".equals(args[0]) || "-h".equals(args[0]))) {
            printUsage();
            return;
        }
        if (args.length > 0 && "stats".equals(args[0])) {
            Path statsPath = Path.of(System.getProperty("user.home"), ".mcp-context-shield", "stats.jsonl");
            for (int i = 1; i < args.length; i++) {
                if (isStatsOption(args[i]) && hasValue(args, i)) {
                    statsPath = ShieldConfig.expandUserHome(args[++i]);
                } else {
                    printUsage();
                    System.exit(2);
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
                } else if ("--config".equals(args[i]) && hasValue(args, i)) {
                    configPath = Path.of(args[++i]);
                } else if (isStatsOption(args[i]) && hasValue(args, i)) {
                    statsOverride = args[++i];
                } else {
                    System.err.println("Unknown option or missing value before '--'");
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
            System.err.println("Cannot load configuration");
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

    private static boolean isStatsOption(String arg) {
        return "--stats-log".equals(arg) || "--stats".equals(arg);
    }

    private static boolean hasValue(String[] args, int i) {
        return i + 1 < args.length && !args[i + 1].isBlank() && !args[i + 1].startsWith("--");
    }

    static String formatStats(Path statsPath) throws Exception {
        if (statsPath == null || !Files.exists(statsPath)) {
            String safePath = new RedactionEngine().redactLine(String.valueOf(statsPath));
            return "No stats file found at: " + safePath + System.lineSeparator();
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
        System.err.println("  mcp-context-shield --help | --version");
        System.err.println("  --stats is an alias for --stats-log");
        System.err.println("  mcp-context-shield [--config shield.yaml] [--stats-log stats.jsonl] -- <upstream-cmd> [args...]");
        System.err.println("  mcp-context-shield stats [--stats-log stats.jsonl]");
    }
}
