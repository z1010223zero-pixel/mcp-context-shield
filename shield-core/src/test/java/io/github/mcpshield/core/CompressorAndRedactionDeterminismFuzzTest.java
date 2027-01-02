package io.github.mcpshield.core;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

class CompressorAndRedactionDeterminismFuzzTest {
    private final RedactionEngine redactor = new RedactionEngine();
    private final JvmLogCompressor compressor = new JvmLogCompressor(List.of("com.erp."));

    private String summarize(RedactionEngine.RedactionResult result) {
        return compressor.compress(result.redactedText(), "fixed", result.redactionCount(),
                "read_chunk", "search").summaryText();
    }

    @Test
    void sharedInstancesProduceIdenticalUtf8() throws Exception {
        var random = new Random(98);
        var log = new StringBuilder("BeanCreationException: 启动失败 🧪\r\n"
                + "Caused by: com.erp.StorageException: password=synthetic\n"
                + "    at com.erp.Store.open(Store.java:42)\n");
        for (int i = 0; i < 80; i++) {
            log.append(switch (random.nextInt(3)) {
                case 0 -> "[gc] GC(" + i + ") Pause Full 600ms";
                case 1 -> "java.lang.OutOfMemoryError: heap " + random.nextInt(12);
                default -> "GET /store?item=" + i;
            }).append(random.nextBoolean() ? "\r\n" : "\n");
        }
        String input = log.toString();
        var baseline = redactor.redactLogText(input);
        byte[] masked = baseline.redactedText().getBytes(UTF_8);
        byte[] summary = summarize(baseline).getBytes(UTF_8);
        assertTrue(baseline.redactionCount() > 0 && summary.length > 0);
        var start = new CyclicBarrier(4);
        try (var pool = Executors.newFixedThreadPool(4)) {
            List<Future<Void>> runs = new ArrayList<>();
            for (int worker = 0; worker < 4; worker++) {
                runs.add(pool.submit(() -> {
                    start.await(5, TimeUnit.SECONDS);
                    for (int i = 0; i < 8; i++) {
                        var actual = redactor.redactLogText(input);
                        assertArrayEquals(masked, actual.redactedText().getBytes(UTF_8));
                        assertArrayEquals(summary, summarize(actual).getBytes(UTF_8));
                    }
                    return null;
                }));
            }
            for (var run : runs) run.get();
        }
    }

    @Test
    void secondPassPreservesMarkersAndReportsNoNewRedactions() {
        for (String input : List.of("password=synthetic", "{\"secret\":[1,\r\n2]}",
                "password%3D%7B%22x%22%3A1%7D", "Authorization: Basic synthetic",
                "GET /store?item=synthetic", "GET /store?[REDACTED:QUERY]&item=synthetic",
                "jdbc:postgresql://host/db?user=synthetic", "1.https://user:synthetic@example.test")) {
            var plain = redactor.redactText(input);
            var repeated = redactor.redactText(plain.redactedText());
            assertEquals(plain.redactedText(), repeated.redactedText());
            assertEquals(0, repeated.redactionCount());
            var once = redactor.redactLogText(input);
            assertTrue(once.redactionCount() > 0);
            assertFalse(once.redactedText().contains("synthetic"));
            var twice = redactor.redactLogText(once.redactedText());
            assertEquals(once.redactedText(), twice.redactedText());
            assertEquals(0, twice.redactionCount());
        }
    }

    @Test
    void malformedInputsStayBelowOneSecondEach() {
        summarize(redactor.redactLogText("warmup"));
        for (String input : List.of("a".repeat(32_768) + "://host",
                "%22password%22" + "%20".repeat(16_384) + "!",
                "[".repeat(32_768) + " GC(1) Pause Young",
                "HTTP" + " ".repeat(32_768) + "200",
                "..." + " ".repeat(32_768) + "continued",
                "password=\"" + "\\\\".repeat(16_384))) {
            assertTimeoutPreemptively(Duration.ofSeconds(1), () -> {
                summarize(redactor.redactLogText(input));
            });
        }
    }
}
