package io.github.mcpshield.stdio;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.mcpshield.core.ShieldConfig;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.File;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.PipedInputStream;
import java.io.PipedOutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

@Timeout(30)
class StdioProxyShutdownAndCliMatrixTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String CANARY = "opaque-t90-marker";
    private static final String REQUEST = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\r\n";
    @TempDir Path temp;

    private static List<String> command(Class<?> main, String... args) {
        Path java = Path.of(System.getProperty("java.home"), "bin", File.separatorChar == '\\' ? "java.exe" : "java");
        String cp = System.getProperty("surefire.test.class.path", System.getProperty("java.class.path"));
        var cmd = new ArrayList<>(List.of(java.toString(), "-cp", cp, main.getName()));
        cmd.addAll(List.of(args));
        return cmd;
    }

    public static class Peer {
        public static void main(String[] args) throws Exception {
            Files.writeString(Path.of(args[1]), Long.toString(ProcessHandle.current().pid()));
            var in = new java.io.BufferedReader(new java.io.InputStreamReader(System.in, UTF_8));
            String first = in.readLine();
            if ("reject".equals(args[0])) {
                System.exit(first == null ? 0 : 9);
            }
            if (first == null || JSON.readTree(first).path("id").asInt() != 1) System.exit(10);
            String reply = "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"text\":\"雪🌍\"}}\r\n";
            switch (args[0]) {
                case "exit" -> System.exit(23);
                case "eof" -> {
                    System.out.close();
                    in.readLine();
                }
                case "stall" -> {
                    System.err.println("ready");
                    Thread.sleep(60_000);
                }
                case "length" -> {
                    fragment("Content-Length: " + (reply.getBytes(UTF_8).length - 2) + "\r\n\r\n" + reply);
                    in.readLine();
                }
                case "flood" -> {
                    if (JSON.readTree(in.readLine()).path("id").asInt() != 2) System.exit(11);
                    for (int i = 0; i < 256; i++) System.err.println("x".repeat(2048) + CANARY);
                    System.err.println("drained");
                    fragment(reply);
                    System.exit(24);
                }
                default -> System.exit(12);
            }
        }

        private static void fragment(String text) {
            for (byte b : text.getBytes(UTF_8)) {
                System.out.write(b);
                System.out.flush();
            }
        }
    }

    private record Result(int code, List<JsonNode> messages, String diagnostics) {
        void pending(int index, int id) {
            JsonNode msg = messages.get(index);
            assertEquals(id, msg.path("id").asInt());
            assertEquals(-32099, msg.at("/error/code").asInt());
            assertTrue(msg.at("/error/message").asText().contains("exitCode=" + code));
        }
    }

    private Result run(String mode, String frames) throws Exception {
        Path pid = temp.resolve("peer.pid");
        var runner = new StdioProxyRunner(ShieldConfig.defaults(), command(Peer.class, mode, pid.toString()),
                2000, 1500, 4096, 128);
        var out = new ByteArrayOutputStream();
        var err = new ByteArrayOutputStream();
        var ready = new CountDownLatch(1);
        var failure = new AtomicReference<Throwable>();
        var code = new AtomicReference<Integer>();
        try (var input = new PipedInputStream(4096);
             var writer = new PipedOutputStream(input);
             var diagnostics = new PrintStream(err, true, UTF_8) {
                 @Override public void println(String line) {
                     super.println(line);
                     if (line.endsWith("] ready")) ready.countDown();
                 }
             }) {
            writer.write(frames.getBytes(UTF_8));
            var fragmented = new FilterInputStream(input) {
                @Override public int read(byte[] b, int off, int len) throws IOException {
                    return super.read(b, off, Math.min(1, len));
                }
            };
            Thread session = Thread.startVirtualThread(() -> {
                try {
                    code.set(runner.run(fragmented, out, diagnostics));
                } catch (Throwable t) {
                    failure.set(t);
                }
            });
            if ("stall".equals(mode)) {
                assertTrue(ready.await(8, TimeUnit.SECONDS));
                session.interrupt();
            }
            session.join(12_000);
            assertFalse(session.isAlive(), "runner stalled with client still open");
            if ("stall".equals(mode)) {
                assertInstanceOf(InterruptedException.class, failure.get());
                assertFalse(err.toString(UTF_8).contains(CANARY));
                List<JsonNode> messages = new ArrayList<>();
                for (String line : out.toString(UTF_8).lines().toList()) messages.add(JSON.readTree(line));
                assertEquals(1, messages.size(), "Interrupted active session must still emit exact-once terminal error");
                assertEquals(1, messages.getFirst().path("id").asInt());
                assertEquals(-32099, messages.getFirst().at("/error/code").asInt());
                return null;
            }
            assertNull(failure.get());
            assertFalse(err.toString(UTF_8).contains(CANARY));
            List<JsonNode> messages = new ArrayList<>();
            for (String line : out.toString(UTF_8).lines().toList()) messages.add(JSON.readTree(line));
            return new Result(code.get(), messages, err.toString(UTF_8));
        } finally {
            long child = Long.parseLong(Files.readString(pid));
            var orphan = ProcessHandle.of(child).filter(ProcessHandle::isAlive);
            if (orphan.isPresent()) {
                orphan.get().destroyForcibly();
                orphan.get().onExit().get(5, TimeUnit.SECONDS);
                fail("runner left a live peer");
            }
        }
    }

    @Test void earlyStdoutEof() throws Exception {
        Result result = run("eof", REQUEST);
        assertEquals(0, result.code);
        assertEquals(1, result.messages.size());
        result.pending(0, 1);
    }

    @Test void nonzeroExit() throws Exception {
        Result result = run("exit", REQUEST);
        assertEquals(23, result.code);
        assertEquals(1, result.messages.size());
        result.pending(0, 1);
    }

    @Test void floodThenFragmentedReplyAndPendingFailure() throws Exception {
        Result result = run("flood", REQUEST + REQUEST.replace(":1,", ":2,").replace("\r\n", "\n"));
        assertEquals(24, result.code);
        assertTrue(result.diagnostics.contains("OVERSIZED_STDERR_LINE_OMITTED"));
        assertTrue(result.diagnostics.contains("drained"));
        assertEquals(2, result.messages.size());
        assertEquals("雪🌍", result.messages.getFirst().at("/result/text").asText());
        result.pending(1, 2);
    }

    @Test void fragmentedClientEnvelopeCannotDispatchBody() throws Exception {
        Result result = run("reject", "Content-Length: " + (REQUEST.getBytes(UTF_8).length - 2) + "\r\n\r\n" + REQUEST);
        assertEquals(0, result.code);
        assertEquals(1, result.messages.size());
        assertEquals(-32600, result.messages.getFirst().at("/error/code").asInt());
    }

    @Test void fragmentedUpstreamEnvelopeCannotResolveCall() throws Exception {
        Result result = run("length", REQUEST);
        assertEquals(1, result.messages.size());
        result.pending(0, 1);
        assertTrue(result.diagnostics.contains("Unsupported upstream Content-Length"));
    }

    @Test void interruptionReapsUncooperativePeerAndPropagates() throws Exception {
        run("stall", REQUEST);
    }

    @Test void shutdownInterruptionDuringUpstreamWaitEmitsExactOnceTerminalErrorAndReapsPeer(@TempDir Path tempDir) throws Exception {
        Path pid = tempDir.resolve("shutdown-interrupt.pid");
        CountDownLatch peerReady = new CountDownLatch(1);
        CountDownLatch clientEofSent = new CountDownLatch(1);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        AtomicReference<Throwable> failure = new AtomicReference<>();

        // Long graceShutdownMs (5s) so after client EOF triggers shutdown, the runner deterministically
        // enters stopUpstream()'s upstream.waitFor(graceShutdownMs) where we deliver the interrupt (CS-020).
        StdioProxyRunner runner = new StdioProxyRunner(
                ShieldConfig.defaults(),
                command(Peer.class, "stall", pid.toString(), CANARY),
                5_000,
                1_000,
                64 * 1024,
                256
        );
        byte[] payload = REQUEST.getBytes(UTF_8);
        InputStream synchronizedClientIn = new InputStream() {
            private int pos = 0;

            @Override
            public int read() throws IOException {
                if (pos < payload.length) {
                    return payload[pos++] & 0xFF;
                }
                try {
                    peerReady.await(8, TimeUnit.SECONDS);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                }
                clientEofSent.countDown();
                return -1;
            }

            @Override
            public int read(byte[] b, int off, int len) throws IOException {
                if (pos < payload.length) {
                    int n = Math.min(len, payload.length - pos);
                    System.arraycopy(payload, pos, b, off, n);
                    pos += n;
                    return n;
                }
                try {
                    peerReady.await(8, TimeUnit.SECONDS);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                }
                clientEofSent.countDown();
                return -1;
            }
        };

        try (PrintStream diagnostics = new PrintStream(new OutputStream() {
            private final StringBuilder line = new StringBuilder();
            @Override public void write(int b) {
                err.write(b);
                if (b == '\n') {
                    if (line.toString().contains("ready")) peerReady.countDown();
                    line.setLength(0);
                } else {
                    line.append((char) b);
                }
            }
        }, true, UTF_8)) {
            Thread session = Thread.startVirtualThread(() -> {
                try {
                    runner.run(synchronizedClientIn, out, diagnostics);
                } catch (Throwable t) {
                    failure.set(t);
                }
            });

            // 1. Wait until peer has received REQUEST and clientIn has returned EOF to initiate shutdown
            assertTrue(peerReady.await(8, TimeUnit.SECONDS), "peer did not signal READY");
            assertTrue(clientEofSent.await(8, TimeUnit.SECONDS), "client EOF was not sent");

            // 2. Wait deterministically until runner thread is blocked inside shutdown waitFor(graceShutdownMs)
            long waitDeadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (session.getState() != Thread.State.TIMED_WAITING && System.nanoTime() < waitDeadline) {
                Thread.onSpinWait();
            }
            assertEquals(Thread.State.TIMED_WAITING, session.getState(),
                    "runner should be in TIMED_WAITING inside stopUpstream()");

            // 3. Interrupt during shutdown while client output stream is still writable
            session.interrupt();
            session.join(12_000);
            assertFalse(session.isAlive(), "runner stalled after shutdown interrupt");

            // 4. Verify InterruptedException propagated, exact-once terminal error emitted for id=1, and no leak
            assertInstanceOf(InterruptedException.class, failure.get());
            assertFalse(err.toString(UTF_8).contains(CANARY));
            List<JsonNode> messages = new ArrayList<>();
            for (String line : out.toString(UTF_8).lines().toList()) {
                messages.add(JSON.readTree(line));
            }
            assertEquals(1, messages.size(), "Expected exact-once terminal error for accepted id=1, got: " + messages);
            assertEquals(1, messages.getFirst().path("id").asInt());
            assertEquals(-32099, messages.getFirst().at("/error/code").asInt());
        } finally {
            long child = Long.parseLong(Files.readString(pid));
            var orphan = ProcessHandle.of(child).filter(ProcessHandle::isAlive);
            if (orphan.isPresent()) {
                orphan.get().destroyForcibly();
                orphan.get().onExit().get(5, TimeUnit.SECONDS);
                fail("runner left a live peer after shutdown interrupt");
            }
        }
    }

    private void cli(int expected, String... args) throws Exception {
        Process child = new ProcessBuilder(command(ShieldStdioMain.class, args)).start();
        try {
            child.getOutputStream().close();
            assertTrue(child.waitFor(8, TimeUnit.SECONDS));
            String out = new String(child.getInputStream().readAllBytes(), UTF_8);
            String err = new String(child.getErrorStream().readAllBytes(), UTF_8);
            assertFalse((out + err).contains(CANARY));
            assertFalse(err.contains("Exception in thread"));
            assertEquals(expected, child.exitValue());
            if (expected == 2) {
                assertTrue(out.isEmpty());
                assertTrue(err.contains("Usage:"));
            } else {
                assertTrue(out.startsWith("No stats file found"));
            }
        } finally {
            if (child.isAlive()) assertTrue(child.destroyForcibly().waitFor(5, TimeUnit.SECONDS));
        }
    }

    @Test void invalidOptionsAndBlankCommand() throws Exception {
        cli(2, "stats", "--stats", "-h");
        cli(2, "--config", "-h", "--", CANARY);
        cli(2, "--stats-log", "--", CANARY);
        cli(2, "--", " ", CANARY);
        cli(2, "stats", "--stats-log=" + CANARY);
    }

    @Test void statsAliasesOmitOpaqueMissingPath() throws Exception {
        for (String flag : List.of("--stats-log", "--stats")) {
            cli(0, "stats", flag, temp.resolve(CANARY).toString());
        }
    }
}
