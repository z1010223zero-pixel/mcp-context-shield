package io.github.mcpshield.eval;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;

/**
 * Exports the canonical 10 synthetic FaultFixtures cases as JSON with opaque blind sample IDs
 * (sample_01..sample_10) and a deterministic SHA-256 dataset digest for reproducible Stage 1 runs (CS-008).
 *
 * Usage:
 *   java -cp ... io.github.mcpshield.eval.FaultFixturesExportMain [--output /path/to/fixtures.json]
 */
public final class FaultFixturesExportMain {

    public static void main(String[] args) throws Exception {
        Path outputPath = null;
        for (int i = 0; i < args.length; i++) {
            if ("--output".equals(args[i]) && i + 1 < args.length) {
                outputPath = Path.of(args[++i]);
            }
        }

        ObjectMapper mapper = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);
        List<FaultFixtures.FaultCase> cases = FaultFixtures.allCases();
        ArrayNode casesArr = mapper.createArrayNode();
        MessageDigest digest = MessageDigest.getInstance("SHA-256");

        for (int i = 0; i < cases.size(); i++) {
            FaultFixtures.FaultCase fc = cases.get(i);
            ObjectNode item = casesArr.addObject();
            item.put("blind_id", String.format("sample_%02d", i + 1));
            item.put("case_id", fc.id());
            item.put("negative_control", fc.isNegativeControl());
            item.put("expected_verdict", fc.expectedVerdict());
            item.put("expected_line", fc.expectedRootCauseLine());
            ArrayNode kw = item.putArray("expected_keywords");
            for (String s : fc.requiredEvidenceSubstrings()) {
                kw.add(s);
            }
            ArrayNode secrets = item.putArray("synthetic_secrets");
            for (String s : fc.injectedSecrets()) {
                secrets.add(s);
            }
            item.put("raw_log", fc.rawLog());
            String blindId = String.format("sample_%02d", i + 1);
            digest.update(blindId.getBytes(StandardCharsets.UTF_8));
            digest.update((byte) 0);
            digest.update(fc.id().getBytes(StandardCharsets.UTF_8));
            digest.update((byte) 0);
            digest.update(Boolean.toString(fc.isNegativeControl()).getBytes(StandardCharsets.UTF_8));
            digest.update((byte) 0);
            digest.update(fc.expectedVerdict().getBytes(StandardCharsets.UTF_8));
            digest.update((byte) 0);
            digest.update(Integer.toString(fc.expectedRootCauseLine()).getBytes(StandardCharsets.UTF_8));
            digest.update((byte) 0);
            digest.update(String.join(",", fc.requiredEvidenceSubstrings()).getBytes(StandardCharsets.UTF_8));
            digest.update((byte) 0);
            digest.update(String.join(",", fc.injectedSecrets()).getBytes(StandardCharsets.UTF_8));
            digest.update((byte) 0);
            digest.update(fc.rawLog().getBytes(StandardCharsets.UTF_8));
            digest.update((byte) 0);
        }

        ObjectNode root = mapper.createObjectNode();
        root.put("dataset_sha256", HexFormat.of().formatHex(digest.digest()));
        root.put("case_count", cases.size());
        root.set("cases", casesArr);

        String json = mapper.writeValueAsString(root);
        if (outputPath != null) {
            Files.writeString(outputPath, json, StandardCharsets.UTF_8);
        } else {
            System.out.println(json);
        }
    }
}
