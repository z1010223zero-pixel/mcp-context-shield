package io.github.mcpshield.eval;

import io.github.mcpshield.core.EvidenceStore;
import io.github.mcpshield.core.JvmLogCompressor;
import io.github.mcpshield.core.RedactionEngine;
import io.github.mcpshield.core.StatsLogger;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Offline comparative evaluation harness (consumes ZERO external LLM quota).
 * Compares:
 *   1. Direct passthrough (原生直连)
 *   2. Built-in head/tail baseline (自建 head/tail 基线 — explicitly NOT claiming to be mcp_trunc_proxy)
 *   3. MCP Context Shield v0.1 (redact -> JVM evidence summary -> BLIND chunk verification parsed solely from summary)
 *
 * Scope boundary: measures offline evidence recall and blind line-number traceability only;
 * does NOT claim live LLM diagnostic accuracy or real client billing savings.
 */
class ComparativeEvalTest {

    private static final Pattern SUMMARY_LINE_ANCHOR = Pattern.compile("(?:^|\\s)L(\\d+):\\s+(.+)$");
    private static final Pattern FIRST_AT_LINE = Pattern.compile("first at L(\\d+)");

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

    /**
     * Blindly picks 1-2 verification anchor line numbers using ONLY the compressed summary text
     * (ZERO access to ground-truth expectedRootCauseLine).
     * Strategy:
     *   - Primary anchor: first explicit exception/GC/timeout signal line (L<n>:) in the summary,
     *     falling back to thread-lock "first at L<n>" or first any L<n>: anchor.
     *   - Secondary anchor (optional): deepest "Caused by:" line if separated by > 10 lines from primary anchor.
     */
    private static List<Integer> extractBlindAnchorLinesFromSummary(String summaryText) {
        int primarySignalAnchor = -1;
        int firstThreadLockAnchor = -1;
        int lastCausedByLine = -1;
        int firstAnyAnchorLine = -1;

        for (String line : summaryText.split("\n")) {
            Matcher m = SUMMARY_LINE_ANCHOR.matcher(line);
            if (m.find()) {
                int lineNo = Integer.parseInt(m.group(1));
                String content = m.group(2);
                if (firstAnyAnchorLine == -1) {
                    firstAnyAnchorLine = lineNo;
                }
                if (primarySignalAnchor == -1 && (content.contains("Exception")
                        || content.contains("Error")
                        || content.contains("Full GC")
                        || content.contains("Pause Full")
                        || content.contains("timed out after")
                        || content.contains("deadlock")
                        || content.matches(".*HTTP(?:/[0-9.]+)? 50[234]\\b.*"))) {
                    primarySignalAnchor = lineNo;
                }
                if (content.contains("Caused by:")) {
                    lastCausedByLine = lineNo;
                }
            }
            if (firstThreadLockAnchor == -1 && line.contains("first at L")) {
                Matcher lm = FIRST_AT_LINE.matcher(line);
                if (lm.find()) {
                    firstThreadLockAnchor = Integer.parseInt(lm.group(1));
                }
            }
        }

        List<Integer> anchors = new ArrayList<>();
        int first = primarySignalAnchor > 0 ? primarySignalAnchor
                : (firstThreadLockAnchor > 0 ? firstThreadLockAnchor
                : (firstAnyAnchorLine > 0 ? firstAnyAnchorLine : 1));
        anchors.add(first);
        if (lastCausedByLine > 0 && Math.abs(lastCausedByLine - first) > 10) {
            anchors.add(lastCausedByLine);
        }
        return anchors;
    }

    @Test
    void runTenCaseOfflineComparativeEvaluation() {
        evaluate(FaultFixtures.allCases(), false);
    }

    @Test
    void stage2ExactEvidenceAndCompression() {
        evaluate(FaultFixtures.stage2Cases(), true);
    }

    private void evaluate(List<FaultFixtures.FaultCase> cases, boolean stage2) {
        RedactionEngine redactor = new RedactionEngine();
        JvmLogCompressor compressor = new JvmLogCompressor(List.of("com.erp."));
        EvidenceStore store = new EvidenceStore(900L, 16 * 1024 * 1024L);

        System.out.println("\n=== OFFLINE COMPARATIVE EVALUATION REPORT (" + cases.size()
                + " Java/JVM Fault Cases, Blind Summary Anchors, 0 LLM Quota) ===");
        System.out.printf("%-36s | %-7s | %-11s | %-9s | %-11s | %-24s | %-8s%n",
                "Case", "RawTok", "HeadTailTok", "HT Recall", "ShieldTok*", "BlindRecall", "Secrets0");
        System.out.println("-".repeat(124));

        int rawTotal = 0;
        int shieldTotal = 0;
        int evidenceLines = 0;
        for (FaultFixtures.FaultCase fc : cases) {
            int rawTokens = StatsLogger.estimateTokens(fc.rawLog());

            // Baseline: built-in head/tail (first 25 + last 25 lines)
            String htSummary = builtInHeadTailBaseline(fc.rawLog(), 25, 25);
            int htTokens = StatsLogger.estimateTokens(htSummary);
            boolean htRecalled = fc.isNegativeControl()
                    ? false // head/tail gives no insufficient-evidence warning & misses mid-log symptom
                    : fc.requiredEvidenceSubstrings().stream().allMatch(htSummary::contains);

            // Shield v0.1: redact FIRST -> store -> JVM compress -> BLIND chunk verification from summary ONLY
            RedactionEngine.RedactionResult red = redactor.redactLogText(fc.rawLog());
            EvidenceStore.StoreResult stored = store.storeRedacted("eval_sess", "eval_up", "fetch_log", red.redactedText());
            assertEquals(EvidenceStore.Status.OK, stored.status(), "Store failed for " + fc.id());
            String handle = stored.handleId();
            JvmLogCompressor.CompressionOutput comp = compressor.compress(
                    red.redactedText(), handle, red.redactionCount(), "shield_read_chunk", "shield_search_output"
            );
            String shSummary = comp.summaryText();

            // Blind retrieval: parse 1-2 anchor lines SOLELY from compressed summary (zero ground-truth oracle!)
            List<Integer> blindAnchors = extractBlindAnchorLinesFromSummary(shSummary);
            StringBuilder retrievedChunks = new StringBuilder();
            int chunkTokens = 0;
            for (int anchor : blindAnchors) {
                EvidenceStore.ReadResult verifyChunk = store.readChunk("eval_sess", "eval_up", handle,
                        Math.max(1, anchor - 2), 12);
                assertEquals(EvidenceStore.Status.OK, verifyChunk.status());
                retrievedChunks.append(verifyChunk.content()).append('\n');
                chunkTokens += StatsLogger.estimateTokens(verifyChunk.content());
            }
            String verifiedText = retrievedChunks.toString();
            int shTotalTokens = StatsLogger.estimateTokens(shSummary) + chunkTokens;

            // Verify evidence recall & exact original line number preservation against ground truth
            boolean shRecalled = fc.requiredEvidenceSubstrings().stream().allMatch(shSummary::contains);
            boolean exactLinePreserved = fc.expectedRootCauseLine() <= 0 || verifiedText.contains("L" + fc.expectedRootCauseLine() + ":");

            // Verify ZERO injected secrets remain in summary OR any cached chunk
            boolean zeroSecretLeak = fc.injectedSecrets().stream()
                    .noneMatch(sec -> shSummary.contains(sec) || verifiedText.contains(sec) || red.redactedText().contains(sec));

            System.out.printf("%-36s | %-7d | %-11d | %-9s | %-11d | %-24s | %-8s%n",
                    fc.id(), rawTokens, htTokens,
                    htRecalled ? "PASS" : "MISS",
                    shTotalTokens,
                    (shRecalled && exactLinePreserved) ? (fc.expectedRootCauseLine() > 0 ? "PASS(" + blindAnchors + "->L" + fc.expectedRootCauseLine() + ")" : "PASS(NO_ROOT_CAUSE)") : "FAIL",
                    zeroSecretLeak ? "PASS(" + red.redactionCount() + ")" : "LEAK!");

            assertTrue(shRecalled, "Shield failed to recall required evidence for " + fc.id());
            assertTrue(exactLinePreserved, "Blind chunks " + blindAnchors + " missed expected L" + fc.expectedRootCauseLine() + " for " + fc.id());
            assertTrue(zeroSecretLeak, "Secret leaked in " + fc.id());
            rawTotal += rawTokens;
            shieldTotal += shTotalTokens;
            if (stage2) {
                System.out.printf(Locale.ROOT, "%s reduction %.2f%%%n", fc.id(), 100.0 * (rawTokens - shTotalTokens) / rawTokens);
                assertTrue(shTotalTokens * 10 <= rawTokens, "Expected >=90% savings including verification");
                assertEquals(fc.isNegativeControl(), shSummary.contains("INSUFFICIENT_EVIDENCE_WARNING"));
                String[] original = fc.rawLog().split("\n", -1);
                String[] scrubbed = red.redactedText().split("\n", -1);
                assertEquals(original.length, scrubbed.length);
                // Score only AFTER blind reads. Require the full line, not just its number.
                for (int i = 0; i < original.length; i++) {
                    if (fc.requiredEvidenceSubstrings().contains(original[i]) || original[i].contains("https://")
                            || i + 1 == fc.expectedRootCauseLine()) {
                        evidenceLines++;
                        String anchor = "L" + (i + 1) + ": " + scrubbed[i];
                        assertTrue(shSummary.lines().anyMatch(anchor::equals), "Missing summary L" + (i + 1));
                        assertTrue(verifiedText.lines().anyMatch(anchor::equals), "Missing blind chunk L" + (i + 1));
                    }
                }
                if (!fc.injectedSecrets().isEmpty()) {
                    String masked = fc.id().equals("case17_secret_endpoint")
                            ? "GET https://api.internal/orders?[REDACTED:QUERY]"
                            : "Invalid datasource password=[REDACTED";
                    assertTrue(shSummary.contains(masked));
                    assertTrue(verifiedText.contains(masked));
                    for (String secret : fc.injectedSecrets()) {
                        assertTrue(fc.rawLog().contains(secret));
                        var search = store.search("eval_sess", "eval_up", handle, secret, false, 0, 1);
                        assertEquals(EvidenceStore.Status.OK, search.status());
                        assertEquals(0, search.totalMatches());
                    }
                }
            }
            if (fc.isNegativeControl()) {
                assertTrue(comp.insufficientEvidence(), "Negative control must flag insufficientEvidence=true");
            } else {
                assertFalse(comp.insufficientEvidence(), "Positive case must not flag insufficientEvidence");
            }
        }
        if (stage2) {
            assertEquals(40, evidenceLines);
            assertEquals("96.76", String.format(Locale.ROOT, "%.2f", 100.0 * (rawTotal - shieldTotal) / rawTotal));
            System.out.printf(Locale.ROOT, "Stage 2: %d -> %d estimated tokens (%.2f%% reduction), "
                            + "%d/%d exact summary and blind chunk anchors (100%%), %d/%d cases (100%% evidence)%n",
                    rawTotal, shieldTotal, 100.0 * (rawTotal - shieldTotal) / rawTotal,
                    evidenceLines, evidenceLines, cases.size(), cases.size());
        }
        System.out.println("*ShieldTok includes BOTH compressed summary AND all blind 12-line read_chunk verification calls.");
    }
}
