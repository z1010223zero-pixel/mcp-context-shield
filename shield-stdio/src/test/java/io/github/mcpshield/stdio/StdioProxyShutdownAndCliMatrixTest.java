package io.github.mcpshield.stdio;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.mcpshield.core.ShieldConfig;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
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
