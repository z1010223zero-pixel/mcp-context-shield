package io.github.mcpshield.stdio;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.management.HotSpotDiagnosticMXBean;
import io.github.mcpshield.core.ShieldConfig;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.io.*;
import java.lang.management.ManagementFactory;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

@Timeout(value = 15, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class StdioProxyFramingAndLifecycleTest {
    private static final int LIMIT = 256;
    private static final String SECRET = "OpaqueCanary7832";
    private static final String TEXT = "é雪🚀";
    private static final String REQUEST = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n";
    private static final ObjectMapper JSON = new ObjectMapper();

    @TempDir Path temp;

    // Invoked with only test-classes on the classpath. No shell, SDK or external interpreter.
    public static class Peer {
        public static void main(String[] args) throws Exception {
            BufferedReader input = new BufferedReader(new InputStreamReader(System.in, UTF_8));
            String first = input.readLine();
            if (first == null) return;
            switch (args[0]) {
                case "echo" -> {
                    String second = input.readLine();
                    if (!first.contains(TEXT) || !second.contains(TEXT) || input.readLine() != null) {
                        System.exit(9);
                    }
                    reply(1, "\r\n");
                    reply(2, "\n");
                }
                case "crash" -> Runtime.getRuntime().halt(17);
                case "eof" -> {
                    System.out.print("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"" + SECRET);
                    System.out.close();
                    input.readLine(); // still alive until the proxy closes stdin
                }
                case "overflow" -> {
                    System.out.print(SECRET + "x".repeat(LIMIT));
                    System.out.flush();
                    input.readLine();
                }
                case "flood" -> {
                    byte[] block = (SECRET + "x".repeat(4096)).getBytes(UTF_8);
                    for (int i = 0; i < 512; i++) System.err.write(block);
                    if (System.err.checkError()) System.exit(8);
                    reply(1, "\n");
                }
                case "garbage" -> {
                    System.out.println("invalid frame " + SECRET);
                    System.out.println("{broken:" + SECRET);
                    reply(1, "\n");
                }
                default -> System.exit(10);
            }
        }

        private static void reply(int id, String terminator) {
            String frame = "{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"result\":{\"text\":\"" + TEXT + "\"}}";
            for (byte b : (frame + terminator).getBytes(UTF_8)) {
                System.out.write(b);
                System.out.flush();
            }
        }
    }

    private record Result(int code, String output, String diagnostics) {
        JsonNode single() throws IOException {
            assertEquals(1, output.lines().count());
            return JSON.readTree(output);
        }
    }

    private Result run(String scenario, String frames, boolean keepOpen) throws Exception {
        Path java = Path.of(System.getProperty("java.home"), "bin", File.separatorChar == '\\' ? "java.exe" : "java");
        String classes = Path.of(Peer.class.getProtectionDomain().getCodeSource().getLocation().toURI()).toString();
        var runner = new StdioProxyRunner(ShieldConfig.defaults(),
                List.of(java.toString(), "-cp", classes, Peer.class.getName(), scenario),
                3000, 1000, LIMIT, 128);
        var out = new ByteArrayOutputStream();
        var err = new ByteArrayOutputStream();
        try (var input = new PipedInputStream(4096);
             var writer = new PipedOutputStream(input)) {
            writer.write(frames.getBytes(UTF_8));
            if (!keepOpen) writer.close();
            // Force decoder refills inside every multibyte sequence, even when OS writes coalesce.
            var fragmented = new FilterInputStream(input) {
                @Override public int read(byte[] bytes, int off, int len) throws IOException {
                    return super.read(bytes, off, Math.min(len, 1));
                }
            };
            int code = runner.run(fragmented, out, new PrintStream(err, true, UTF_8));
            assertFalse(out.toString(UTF_8).contains(SECRET));
            assertFalse(err.toString(UTF_8).contains(SECRET));
            // Thread.getAllStackTraces omits virtual threads. Java 21's dump includes them.
            Path dump = temp.resolve("threads.json");
            ManagementFactory.getPlatformMXBean(HotSpotDiagnosticMXBean.class)
                    .dumpThreads(dump.toString(), HotSpotDiagnosticMXBean.ThreadDumpFormat.JSON);
            for (JsonNode name : JSON.readTree(Files.readString(dump)).findValues("name")) {
                assertFalse(name.asText().startsWith("mcp-shield-"), name::asText);
            }
            return new Result(code, out.toString(UTF_8), err.toString(UTF_8));
        }
    }

    @Test
    void fragmentedUtf8MixedTerminatorsAtLimitAndClientEof() throws Exception {
        String frame = REQUEST.stripTrailing().replace("}", ",\"params\":{\"text\":\"" + TEXT + "\"}}");
        frame += " ".repeat(LIMIT - frame.length());
        Result result = run("echo", frame + "\r\n" + frame.replace("\"id\":1", "\"id\":2") + "\n", false);
        assertEquals(0, result.code());
        List<String> lines = result.output().lines().toList();
        assertEquals(2, lines.size());
        for (int i = 0; i < lines.size(); i++) {
            JsonNode response = JSON.readTree(lines.get(i));
            assertEquals(i + 1, response.path("id").asInt());
            assertEquals(TEXT, response.at("/result/text").asText());
        }
    }

    @Test
    void clientOverflowWithoutNewlineOrEof() throws Exception {
        Result result = run("overflow", SECRET + "x".repeat(LIMIT), true);
        assertEquals(-32600, result.single().at("/error/code").asInt());
        assertTrue(result.diagnostics().contains("257 > 256"));
    }

    private Result pendingFailure(String scenario) throws Exception {
        Result result = run(scenario, REQUEST, true);
        JsonNode error = result.single();
        assertEquals(1, error.path("id").asInt());
        assertEquals(-32099, error.at("/error/code").asInt());
        return result;
    }

    @Test
    void downstreamOverflowWithoutNewlineOrEof() throws Exception {
        assertTrue(pendingFailure("overflow").diagnostics().contains("257 > 256"));
    }

    @Test
    void abruptNonzeroExitWithClientStillOpen() throws Exception {
        assertEquals(17, pendingFailure("crash").code());
    }

    @Test
    void partialResponseEofWhileProcessStillAlive() throws Exception {
        assertEquals(0, pendingFailure("eof").code());
    }

    @Test
    void stderrFloodIsDrainedWithBoundedDiagnostics() throws Exception {
        Result result = run("flood", REQUEST, true);
        assertEquals(0, result.code());
        assertTrue(result.diagnostics().contains("UNTERMINATED_OVERSIZED_STDERR_LINE_OMITTED"));
        assertTrue(result.diagnostics().length() < 1024);
        assertEquals(TEXT, result.single().at("/result/text").asText());
    }

    @Test
    void garbageIsOmittedAndNextResponseSurvives() throws Exception {
        Result result = run("garbage", REQUEST, true);
        assertEquals(0, result.code());
        assertTrue(result.diagnostics().contains("Ignored non-JSON"));
        assertEquals(TEXT, result.single().at("/result/text").asText());
    }
}
