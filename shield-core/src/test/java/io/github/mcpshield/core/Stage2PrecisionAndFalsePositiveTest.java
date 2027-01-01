package io.github.mcpshield.core;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class Stage2PrecisionAndFalsePositiveTest {
    private final JvmLogCompressor compressor = new JvmLogCompressor(List.of("com.erp."));

    private JvmLogCompressor.CompressionOutput summarize(String input) {
        var red = new RedactionEngine().redactText(input);
        return compressor.compress(red.redactedText(), "fixed", red.redactionCount(), "read", "search");
    }

    private void assertNoise(String input) {
        var result = summarize(input);
        String text = result.summaryText();
        assertTrue(result.insufficientEvidence(), text);
        assertTrue(text.contains("INSUFFICIENT_EVIDENCE_WARNING"), text);
        assertFalse(result.hasJvmSignal(), text);
        assertFalse(result.hasLockContention(), text);
        assertFalse(result.hasCausedByChain(), text);
        for (String section : List.of("Spring Boot", "OOM", "GC Pause Spikes",
                "Java-level Deadlock Evidence", "Blocked Threads and Locks", "Top Blocked Locks",
                "Downstream HTTP / RPC Failures")) {
            assertFalse(text.contains("## " + section), text);
        }
    }

    @Test
    void healthySpringStartup() {
        assertNoise("""
                INFO Starting OrdersApplication using Java 21
                INFO Creating shared instance of singleton bean 'orderService'
                INFO Finished creating bean 'orderService'
                INFO Started OrdersApplication in 2.4 seconds
                """);
    }

    @Test
    void routinePausesIgnoreCpuAndPhaseTimes() {
        assertNoise("""
                [1.234s][info][gc] GC(1) Pause Young (Normal) 12M->3M(64M) 500.0ms
                [1.234s][info][gc,cpu] GC(1) User=1.24s Sys=0.01s Real=0.50s
                [2.100s][info][gc,phases] GC(2) Worker Total: Sum: 812.0ms
                [2.101s][info][gc] GC(2) Pause Full (System.gc()) 16M->3M(64M) 42.5ms
                [GC (Allocation Failure) [ParNew: 8K->1K(10K), 0.012 secs] 8K->1K(20K), 0.500 secs] [Times: user=1.20 sys=0.01, real=0.50 secs]
                """);
    }

    @Test
    void numbersNearEndpointAreNotGatewayFailures() {
        assertNoise("""
                INFO GET /orders order=502 port=5030 latency=504ms
                INFO processed 503 lines in batch 504
                INFO order=503 order=504 port=5020 latency=502ms
                """);
    }

    @Test
    void parkedAndWaitingWorkersAreNotBlocked() {
        assertNoise("""
                "pool-1-thread-1" #12
                    java.lang.Thread.State: WAITING (parking)
                    at jdk.internal.misc.Unsafe.park(Native Method)
                    - parking to wait for <0x11> (a java.util.concurrent.locks.AbstractQueuedSynchronizer$ConditionObject)
                    at java.util.concurrent.LinkedBlockingQueue.take(LinkedBlockingQueue.java:435)
                "pool-1-thread-2" #13
                    java.lang.Thread.State: TIMED_WAITING (on object monitor)
                    at java.lang.Object.wait(Native Method)
                    at java.util.TimerThread.mainLoop(Timer.java:563)
                    - locked <0x22> (a java.util.TaskQueue)
                """);
    }

    @Test
    void exceptionProseDoesNotMarkCompleteEvidenceAsTruncated() {
        String chain = """
                java.lang.IllegalStateException: insert failed
                    at com.erp.Orders.save(Orders.java:12)
                Caused by: java.sql.SQLException: Data truncated for column 'note' at row 1
                """;
        var result = summarize(chain);
        assertTrue(result.hasCausedByChain(), result.summaryText());
        assertFalse(result.insufficientEvidence(), result.summaryText());
        assertFalse(result.summaryText().contains("INSUFFICIENT_EVIDENCE_WARNING"));
        assertTrue(summarize(chain + "[output truncated]").insufficientEvidence());
    }
}
