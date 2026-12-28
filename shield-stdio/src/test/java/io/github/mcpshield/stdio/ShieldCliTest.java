package io.github.mcpshield.stdio;

import io.github.mcpshield.core.ShieldConfig;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class ShieldCliTest {

    @Test
    void loadExampleYamlUsesSafeConstructorAndExpandsUserHome() throws Exception {
        Path exampleYaml = Path.of("..", "shield.example.yaml").normalize();
        assertTrue(Files.exists(exampleYaml), "Expected shield.example.yaml at " + exampleYaml);

        ShieldConfig cfg = ShieldConfig.loadYaml(exampleYaml);
        assertTrue(cfg.strictMode());
        assertFalse(cfg.failClosedOnUnsupportedContent());
        assertEquals(4096, cfg.thresholdBytes());
        assertTrue(cfg.executeDenylist().contains("execute_sql"));
        assertTrue(cfg.compressAllowlist().contains("fetch_jvm_log"));

        Path resolved = cfg.resolveStatsPath();
        assertNotNull(resolved);
        assertFalse(resolved.toString().startsWith("~"), "Expected '~' to be expanded, got: " + resolved);
        assertTrue(resolved.startsWith(Path.of(System.getProperty("user.home"))));
    }

    @Test
    void formatStatsAggregatesCompressedOverCapacityAndPolicyRejects(@TempDir Path tmp) throws Exception {
        Path stats = tmp.resolve("stats.jsonl");
        String jsonl = String.join("\n",
                "{\"action\":\"COMPRESSED\",\"redactions\":2,\"estRawTokens\":1000,\"estOutTokens\":200}",
                "{\"action\":\"COMPRESSED_OVER_CAPACITY\",\"redactions\":1,\"estRawTokens\":5000,\"estOutTokens\":300}",
                "{\"action\":\"EXECUTION_DENIED\",\"redactions\":0,\"estRawTokens\":0,\"estOutTokens\":0}",
                "{\"action\":\"STRICT_REJECT_NOT_PLAIN_TEXT\",\"redactions\":0,\"estRawTokens\":0,\"estOutTokens\":0}"
        ) + "\n";
        Files.writeString(stats, jsonl);

        String report = ShieldStdioMain.formatStats(stats);
        assertTrue(report.contains("Events recorded : 4"));
        assertTrue(report.contains("Compressed calls: 2"));
        assertTrue(report.contains("Policy rejects  : 2"));
        assertTrue(report.contains("Redactions      : 3"));
        assertTrue(report.contains("Est. raw tokens : 6000"));
        assertTrue(report.contains("Est. out tokens : 500"));
    }

    @Test
    void formatStatsHandlesMissingFileCleanly(@TempDir Path tmp) throws Exception {
        Path missing = tmp.resolve("does-not-exist.jsonl");
        String report = ShieldStdioMain.formatStats(missing);
        assertTrue(report.contains("No stats file found at:"));
    }

    @Test
    void expandUserHomeHandlesBareTildeAbsoluteAndBlankPaths() {
        assertNull(ShieldConfig.expandUserHome(null));
        assertNull(ShieldConfig.expandUserHome("   "));
        assertEquals(Path.of(System.getProperty("user.home")), ShieldConfig.expandUserHome("~"));
        assertEquals(Path.of("/tmp/shield-stats.jsonl"), ShieldConfig.expandUserHome("/tmp/shield-stats.jsonl"));
    }
}
