package io.github.mcpshield.eval;

import io.github.mcpshield.core.EvidenceStore;
import io.github.mcpshield.core.JvmLogCompressor;
import io.github.mcpshield.core.RedactionEngine;
import io.github.mcpshield.core.StatsLogger;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Offline comparative evaluation harness (consumes ZERO external LLM quota).
 * Compares:
 *   1. Direct passthrough (原生直连)
 *   2. Built-in head/tail baseline (自建 head/tail 基线 — explicitly NOT claiming to be mcp_trunc_proxy)
 *   3. MCP Context Shield v0.1 (redact -> JVM evidence summary -> 1-chunk line-number verification)
 */
class ComparativeEvalTest {

    private static String builtInHeadTailBaseline(String text, int headLines, int tailLines) {
        String[] lines = text.split("\n", -1);
        if (lines.length <= headLines + tailLines) {
            return text;
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < headLines; i++) {
            sb.append("L").append(i + 1).append(": ").append(lines[i]).append('\n');
        }
        sb.append("... [omitted ").append(lines.length - headLines - tailLines).append(" middle lines] ...\n");
        for (int i = lines.length - tailLines; i < lines.length; i++) {
            sb.append("L").append(i + 1).append(": ").append(lines[i]).append('\n');
        }
        return sb.toString();
    }

    @Test
    void runFiveCaseOfflineComparativeEvaluation() {
        RedactionEngine redactor = new RedactionEngine();
        JvmLogCompressor compressor = new JvmLogCompressor(List.of("com.erp."));
        EvidenceStore store = new EvidenceStore(900L, 16 * 1024 * 1024L);

        System.out.println("\n=== OFFLINE COMPARATIVE EVALUATION REPORT (5 Java/JVM Fault Cases, 0 LLM API Quota Used) ===");
        System.out.printf("%-34s | %-8s | %-12s | %-12s | %-12s | %-12s | %-8s%n",
                "Case", "RawTok", "HeadTailTok", "HT Recall", "ShieldTok*", "Sh Recall", "Secrets0");
        System.out.println("-".repeat(112));

        for (FaultFixtures.FaultCase fc : FaultFixtures.allCases()) {
            int rawTokens = StatsLogger.estimateTokens(fc.rawLog());

            // Baseline: built-in head/tail (first 25 + last 25 lines)
            String htSummary = builtInHeadTailBaseline(fc.rawLog(), 25, 25);
            int htTokens = StatsLogger.estimateTokens(htSummary);
            boolean htRecalled = fc.isNegativeControl()
                    ? false // head/tail gives no insufficient-evidence warning & misses mid-log symptom
                    : fc.requiredEvidenceSubstrings().stream().allMatch(htSummary::contains);

            // Shield v0.1: redact FIRST -> store -> JVM compress -> verify 1 chunk at expectedRootCauseLine
            RedactionEngine.RedactionResult red = redactor.redactText(fc.rawLog());
            EvidenceStore.StoreResult stored = store.storeRedacted("eval_sess", "eval_up", "fetch_log", red.redactedText());
            assertEquals(EvidenceStore.Status.OK, stored.status(), "Store failed for " + fc.id());
            String handle = stored.handleId();
            JvmLogCompressor.CompressionOutput comp = compressor.compress(
                    red.redactedText(), handle, red.redactionCount(), "shield_read_chunk", "shield_search_output"
            );
            String shSummary = comp.summaryText();

            // Simulate 1 targeted verification read_chunk around expectedRootCauseLine
            EvidenceStore.ReadResult verifyChunk = store.readChunk("eval_sess", "eval_up", handle,
                    Math.max(1, fc.expectedRootCauseLine() - 2), 12);
            assertEquals(EvidenceStore.Status.OK, verifyChunk.status());

            int shTotalTokens = StatsLogger.estimateTokens(shSummary) + StatsLogger.estimateTokens(verifyChunk.content());

            // Verify evidence recall & exact original line number preservation
            boolean shRecalled = fc.requiredEvidenceSubstrings().stream().allMatch(shSummary::contains);
            boolean exactLinePreserved = verifyChunk.content().contains("L" + fc.expectedRootCauseLine() + ":");

            // Verify ZERO injected secrets remain in summary OR cached chunk
            boolean zeroSecretLeak = fc.injectedSecrets().stream()
                    .noneMatch(sec -> shSummary.contains(sec) || verifyChunk.content().contains(sec));

            System.out.printf("%-34s | %-8d | %-12d | %-12s | %-12d | %-12s | %-8s%n",
                    fc.id(), rawTokens, htTokens,
                    htRecalled ? "PASS" : "MISS",
                    shTotalTokens,
                    (shRecalled && exactLinePreserved) ? "PASS(L" + fc.expectedRootCauseLine() + ")" : "FAIL",
                    zeroSecretLeak ? "PASS(" + red.redactionCount() + ")" : "LEAK!");

            assertTrue(shRecalled, "Shield failed to recall required evidence for " + fc.id());
            assertTrue(exactLinePreserved, "Exact original line number L" + fc.expectedRootCauseLine() + " drifted for " + fc.id());
            assertTrue(zeroSecretLeak, "Secret leaked in " + fc.id());
            if (fc.isNegativeControl()) {
                assertTrue(comp.insufficientEvidence(), "Negative control must flag insufficientEvidence=true");
            } else {
                assertFalse(comp.insufficientEvidence(), "Positive case must not flag insufficientEvidence");
            }
        }
        System.out.println("*ShieldTok includes BOTH compressed summary AND 1 targeted 12-line read_chunk verification call.");
    }
}
