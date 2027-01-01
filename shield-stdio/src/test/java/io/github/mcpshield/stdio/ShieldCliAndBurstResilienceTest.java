package io.github.mcpshield.stdio;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.management.HotSpotDiagnosticMXBean;
import io.github.mcpshield.core.ShieldConfig;
import io.github.mcpshield.core.StatsLogger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.io.*;
import java.lang.management.ManagementFactory;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

@Timeout(value = 30, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class ShieldCliAndBurstResilienceTest {
    private static final String SECRET = "OpaqueCanaryT548392";
    private static final ObjectMapper JSON = new ObjectMapper();
    @TempDir Path temp;

    private static List<String> command(Class<?> main, String... args) {
        String java = File.separatorChar == '\\' ? "java.exe" : "java";
        var cmd = new ArrayList<>(List.of(Path.of(System.getProperty("java.home"), "bin", java).toString(),
                "-cp", System.getProperty("surefire.test.class.path", System.getProperty("java.class.path")),
                main.getName()));
        cmd.addAll(List.of(args));
        return cmd;
    }

    private record Result(String out, String err) {}

    private Result cli(int expected, String input, String... args) throws Exception {
        Path stdout = temp.resolve("stdout"), stderr = temp.resolve("stderr");
        Process child = new ProcessBuilder(command(ShieldStdioMain.class, args))
                .redirectOutput(stdout.toFile()).redirectError(stderr.toFile()).start();
        try {
            try (var stdin = child.getOutputStream()) {
                stdin.write(input.getBytes(UTF_8));
            }
            assertTrue(child.waitFor(12, TimeUnit.SECONDS));
            String err = Files.readString(stderr);
            assertFalse(err.contains(SECRET));
            assertFalse(err.contains("Exception in thread"));
            assertEquals(expected, child.exitValue(), err);
            String out = Files.readString(stdout);
            if (expected != 0) {
                assertTrue(out.isEmpty());
                assertFalse(err.isBlank());
            }
            return new Result(out, err);
        } finally {
            if (child.isAlive()) child.destroyForcibly().waitFor();
        }
    }

    @Test void usageErrorsDoNotEchoArguments() throws Exception {
        cli(2, "", "--stats-log", SECRET);
        cli(2, "", "--");
        cli(2, "", "--unknown=" + SECRET, "--", "unused");
        cli(2, "", "stats", "--unknown=" + SECRET);
        cli(2, "", "--config", "--", SECRET);
        cli(2, "", "stats", "--stats-log");
        cli(2, "", "--", temp.resolve(SECRET).toString());
    }

    @Test void helpAndVersionNeedNoUpstream() throws Exception {
        assertTrue(cli(0, "", "--help").err.contains("Usage:"));
        assertTrue(cli(0, "", "--version").out.strip().matches("mcp-context-shield \\S+"));
    }

    @Test void rejectsInaccessibleAndMalformedConfiguration() throws Exception {
        Path dir = Files.createDirectory(temp.resolve(SECRET));
        Path file = dir.resolve("config.yaml");
        // A regular file as parent fails even with elevated privileges.
        Files.writeString(file, "strictMode: [" + SECRET);
        for (Path bad : List.of(dir, file.resolve("child"), file)) {
            assertTrue(cli(2, "", "--config", bad.toString(), "--", "unused").err
                    .contains("Cannot load configuration"));
        }
        if (File.separatorChar == '\\') {
            Files.writeString(file, "strictMode: true");
            try (var lock = Files.newByteChannel(file, java.nio.file.StandardOpenOption.READ,
                    com.sun.nio.file.ExtendedOpenOption.NOSHARE_READ)) {
                assertTrue(cli(2, "", "--config", file.toString(), "--", "unused").err
                        .contains("Cannot load configuration"));
            }
        }
        Files.writeString(file, "virtualToolPrefix: " + SECRET + "a".repeat(4 * 1024 * 1024));
        assertTrue(cli(2, "", "--config", file.toString(), "--", "unused").err
                .contains("Cannot load configuration"));
    }

    @Test void invalidStatsPathIsRejectedBeforeStartingUpstream() throws Exception {
        Path file = temp.resolve("config.yaml");
        Files.writeString(file, "statsLogPath: \"" + SECRET + "\\0invalid\"");
        // Launching this missing executable first would give an IO error instead.
        assertTrue(cli(2, "", "--config", file.toString(), "--", temp.resolve(SECRET).toString())
                .err.contains("Invalid file path"));
    }

    @Test void corruptStatsDoNotHideLaterRowsOrExposeInput() throws Exception {
        Path stats = temp.resolve(SECRET);
        String row = "{\"action\":\"COMPRESSED\",\"redactions\":1,\"estRawTokens\":8,\"estOutTokens\":2}\n";
        Files.writeString(stats, row + "{" + SECRET + "\n" + row + "{");
        String report = cli(0, "", "stats", "--stats", stats.toString()).out;
        assertFalse(report.contains(SECRET));
        assertTrue(report.contains("Events recorded : 2"));
        assertTrue(report.contains("Est. raw tokens : 16"));
        cli(2, "", "stats", "--stats-log", Files.createDirectory(temp.resolve(SECRET + "dir")).toString());
    }

    @Test void unwritableStatsDoNotBreakProxy() throws Exception {
        Path dir = Files.createDirectory(temp.resolve(SECRET));
        var args = new ArrayList<>(List.of("--stats", dir.toString(), "--"));
        args.addAll(command(Peer.class, "reply"));
        String response = cli(0, call(1, "echo", ""), args.toArray(String[]::new)).out;
        assertEquals("reply1", JSON.readTree(response).at("/result/content/0/text").asText());
    }

    private static String call(int id, String name, String handle) {
        return """
                {"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"%s",\
                "arguments":{"handle_id":"%s","query":"needle"}}}
                """.formatted(id, name, handle);
    }

    public static class Peer {
        public static void main(String[] args) throws Exception {
            var input = new BufferedReader(new InputStreamReader(System.in, UTF_8));
            int count = 0;
            String line;
            while ((line = input.readLine()) != null) {
                JsonNode request = JSON.readTree(line);
                count++;
                if (args[0].equals("notify")) {
                    if (request.has("id") || !request.path("method").asText().equals("notifications/progress"))
                        System.exit(3);
                    continue;
                }
                if (args[0].equals("pending")) continue;
                int id = request.path("id").asInt();
                var response = JSON.createObjectNode().put("jsonrpc", "2.0").put("id", id);
                var result = response.putObject("result");
                if (request.path("method").asText().equals("tools/list")) {
                    result.putArray("tools").addObject().put("name", "logs").putObject("inputSchema").put("type", "object");
                } else {
                    String body = switch (request.at("/params/name").asText()) {
                        case "logs" -> "needle\n" + "ordinary line\n".repeat(500);
                        case "echo" -> "reply" + id;
                        default -> throw new AssertionError("unexpected upstream call");
                    };
                    result.putArray("content").addObject().put("type", "text").put("text", body);
                }
                System.out.println(response);
            }
            if (!args[0].equals("reply") && count != 24) System.exit(4);
        }
    }

    private Path stats() { return temp.resolve("stats.jsonl"); }

    private void run(String mode, InputStream in, OutputStream out) throws Exception {
        Path config = temp.resolve("config.yaml");
        Files.writeString(config, "compressAllowlist: [logs]\nstatsLogPath: '" +
                stats().toString().replace("'", "''") + "'\n");
        var runner = new StdioProxyRunner(ShieldConfig.loadYaml(config), command(Peer.class, mode), 5000, 1000);
        var err = new ByteArrayOutputStream();
        assertEquals(0, runner.run(in, out, new PrintStream(err, true, UTF_8)));
        assertFalse(err.toString(UTF_8).contains(SECRET));

        // HotSpot's JSON dump includes virtual threads, unlike Thread.getAllStackTraces().
        Path dump = temp.resolve("threads.json");
        ManagementFactory.getPlatformMXBean(HotSpotDiagnosticMXBean.class)
                .dumpThreads(dump.toString(), HotSpotDiagnosticMXBean.ThreadDumpFormat.JSON);
        for (JsonNode name : JSON.readTree(Files.readString(dump)).findValues("name")) {
            assertFalse(name.asText().startsWith("mcp-shield-"), name::asText);
        }
    }

    private void assertEvents(Map<String, Integer> expected) throws IOException {
        var actual = new HashMap<String, Integer>();
        for (String line : Files.readAllLines(stats())) {
            assertFalse(line.contains(SECRET));
            actual.merge(JSON.readTree(line).required("action").asText(), 1, Integer::sum);
        }
        assertEquals(expected, actual);
        assertEquals(expected.values().stream().mapToInt(Integer::intValue).sum(), StatsLogger.aggregate(stats()).calls());
    }

    @Test void burstCorrelatesCachedReadsSearchesAndUpstreamReplies() throws Exception {
        try (var input = new PipedInputStream(65536);
             var client = new PipedOutputStream(input);
             var responses = new PipedInputStream(65536);
             var output = new PipedOutputStream(responses);
             var reader = new BufferedReader(new InputStreamReader(responses, UTF_8))) {
            var task = new FutureTask<Void>(() -> {
                run("reply", input, output);
                return null;
            });
            Thread.startVirtualThread(task);
            client.write("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n".getBytes(UTF_8));
            client.flush();
            assertEquals(1, JSON.readTree(reader.readLine()).path("id").asInt());
            client.write(call(2, "logs", "").getBytes(UTF_8));
            client.flush();
            String summary = JSON.readTree(reader.readLine()).at("/result/content/0/text").asText();
            String handle = summary.lines().filter(l -> l.startsWith("handle_id: ")).findFirst()
                    .orElseThrow().substring("handle_id: ".length()).trim();

            // At most four local calls, even if no worker runs until after EOF.
            var requests = new StringBuilder();
            var expected = new HashMap<Integer, String>();
            for (int id = 3; id <= 26; id++) {
                String tool = switch (id % 12) {
                    case 4 -> "shield_read_chunk";
                    case 10 -> "shield_search_output";
                    default -> "echo";
                };
                requests.append(call(id, tool, handle));
                expected.put(id, tool);
            }
            client.write(requests.toString().getBytes(UTF_8));
            client.close();
            task.get(15, TimeUnit.SECONDS);
            output.close();
            String line;
            while ((line = reader.readLine()) != null) {
                JsonNode reply = JSON.readTree(line);
                int id = reply.required("id").intValue();
                String tool = expected.remove(id);
                assertNotNull(tool, "duplicate or unexpected id " + id);
                String text = reply.at("/result/content/0/text").asText();
                if (tool.equals("echo")) assertEquals("reply" + id, text);
                else {
                    assertTrue(text.startsWith(tool.equals("shield_read_chunk") ? "[EVIDENCE CHUNK" : "[EVIDENCE SEARCH"));
                    assertTrue(text.contains("needle"));
                }
            }
            assertTrue(expected.isEmpty());
        }
        assertEvents(Map.of("COMPRESSED", 1, "VIRTUAL_READ_CHUNK", 2, "VIRTUAL_SEARCH", 2,
                "PASSTHROUGH_TOOL_NOT_IN_COMPRESS_ALLOWLIST", 20));
    }

    @Test void notificationsOnlyAreForwardedWithoutRepliesOrStats() throws Exception {
        String notification = "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n";
        var out = new ByteArrayOutputStream();
        run("notify", new ByteArrayInputStream(notification.repeat(24).getBytes(UTF_8)), out);
        assertEquals(0, out.size());
        assertFalse(Files.exists(stats()));
    }

    @Test void midFlightDisconnectAccountsForEveryPendingCallDespiteBrokenOutput() throws Exception {
        var frames = new StringBuilder();
        for (int id = 1; id <= 24; id++) frames.append(call(id, "echo", SECRET));
        // Peer consumes all requests but withholds replies until the client disconnects.
        var broken = OutputStream.nullOutputStream();
        broken.close();
        run("pending", new ByteArrayInputStream(frames.toString().getBytes(UTF_8)), broken);
        assertEvents(Map.of("UPSTREAM_EXITED_PENDING", 24));
    }
}
