package com.agentnotary.core.acta;

import com.agentnotary.core.ledger.LedgerAccountRef;
import com.agentnotary.core.ledger.LedgerEffect;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.HumanApproval;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.model.RailConfirmation;
import com.agentnotary.core.sign.BcMlDsaSigner;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Shared by the 2026-10-06 parse-hardening tests (verifier actions A1-A5, report
 * _verifier-fidez-strict-parsing-2026-10-06): three genuine signed actas built with a key generated here (a v4 payment
 * with a rail confirmation, a human approval and every uniqueItems list non-empty; the v5 payment and the v5 refusal of
 * ActaJsonRefusalNullKeyTest), and read access to the current acta schema files.
 */
final class ActaParseHardeningFixtures {

    static final ObjectMapper M = new ObjectMapper();
    static final Path SCHEMA_DIR = Path.of("..", "schemas", "current");
    private static final String PLACEHOLDER = "@@PARSE_HARDENING_RAW@@";
    private static final KeyPair KEYS = BcMlDsaSigner.generateKeyPair();
    private static final Map<String, JsonNode> SCHEMAS = new HashMap<>();

    private ActaParseHardeningFixtures() {
    }

    static ObjectNode v4RailApproval() {
        MandateSnapshot m = new MandateSnapshot("m-ph-4", 2, "pr-ph", 900_000L, 4_000_000L, Set.of("USD", "EUR"),
                Set.of("seller-ph", "other-ph"), Set.of("bad-ph"), 50_000L, Set.of("appr-ph"),
                Instant.parse("2026-09-01T00:00:00Z"), Instant.parse("2027-01-31T00:00:00Z"),
                null, null, null, null, null, null, null, null, null);
        ActionEventCore e = new ActionEventCore("payment", "seller-ph", 70_000L, "USD", "rail-ref-ph", "intent-ph",
                Instant.parse("2026-10-06T11:58:30Z"));
        RailConfirmation rail = new RailConfirmation("rtx-ph", 70_000L, "USD", "seller-ph");
        HumanApproval approval = new HumanApproval("ap-ph", "appr-ph", Instant.parse("2026-10-06T11:50:00Z"),
                Instant.parse("2026-10-07T11:50:00Z"), "m-ph-4", 2, "seller-ph", 70_000L, "USD", "AAAA");
        LedgerEffect fx = new LedgerEffect(LedgerAccountRef.principal("pr-ph", "USD"),
                LedgerAccountRef.counterparty("seller-ph", "USD"), 1_000_000L, 930_000L, 0L, 70_000L);
        return tree(ActaBuilder.build("acta-0123abcd-0000-4000-8000-0000000d0004", Instant.parse("2026-10-06T12:00:00Z"),
                Instant.parse("2026-10-06T11:59:10Z"), m, e, rail, approval, 70_000L, fx, 300L,
                ActaCanonical.GENESIS_HASH, 1L, new BcMlDsaSigner(KEYS), true, true, "d4".repeat(32),
                ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, "client-ref-ph", null, null, null, null, null, null));
    }

    static ObjectNode v5Payment() {
        return tree(ActaJsonRefusalNullKeyTest.v5Payment());
    }

    static ObjectNode v5Refusal() {
        return tree(ActaJsonRefusalNullKeyTest.v5Refusal());
    }

    static Map<String, ObjectNode> signedDocs() {
        Map<String, ObjectNode> docs = new LinkedHashMap<>();
        docs.put("v4-rail-approval", v4RailApproval());
        docs.put("v5-payment", v5Payment());
        docs.put("v5-refusal", v5Refusal());
        return docs;
    }

    static ObjectNode tree(ActaRecord record) {
        try {
            return (ObjectNode) M.readTree(ActaJson.toJson(record));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** ActaJson.fromJson, then offline verify with the public key the acta embeds (a public key, not a secret). */
    static boolean verifiesPass(String json) throws Exception {
        byte[] pub = Base64.getDecoder().decode(M.readTree(json).get("notaryPublicKeyBase64").asText());
        return ActaOfflineVerifier.verify(ActaJson.fromJson(json), pub).overallPass();
    }

    /** The document with the value at {@code pointer} replaced by the literal JSON text {@code raw}. */
    static String withRaw(ObjectNode root, String pointer, String raw) {
        ObjectNode copy = root.deepCopy();
        int cut = pointer.lastIndexOf('/');
        JsonNode parent = cut == 0 ? copy : copy.at(pointer.substring(0, cut));
        String last = pointer.substring(cut + 1);
        if (parent.isArray()) {
            ((ArrayNode) parent).set(Integer.parseInt(last), TextNode.valueOf(PLACEHOLDER));
        } else {
            if (!parent.has(last)) {
                throw new IllegalStateException("precondition: " + pointer + " is present in the genuine acta");
            }
            ((ObjectNode) parent).set(last, TextNode.valueOf(PLACEHOLDER));
        }
        return copy.toString().replace("\"" + PLACEHOLDER + "\"", raw);
    }

    static JsonNode schemaFile(String name) {
        return SCHEMAS.computeIfAbsent(name, n -> {
            try {
                return M.readTree(SCHEMA_DIR.resolve(n).toFile());
            } catch (Exception e) {
                throw new IllegalStateException("schema not readable: " + SCHEMA_DIR.resolve(n).toAbsolutePath(), e);
            }
        });
    }

    /** A property schema resolved to the schema of its non-null value: $ref by file name, anyOf/oneOf to the
     *  non-null branch. */
    static JsonNode resolve(JsonNode s) {
        if (s == null || s.isMissingNode()) {
            return s;
        }
        if (s.has("$ref")) {
            String ref = s.get("$ref").asText();
            return resolve(schemaFile(ref.substring(ref.lastIndexOf('/') + 1)));
        }
        for (String combinator : List.of("anyOf", "oneOf")) {
            if (s.has(combinator)) {
                for (JsonNode branch : s.get(combinator)) {
                    JsonNode b = resolve(branch);
                    if (!"null".equals(b.path("type").asText())) {
                        return b;
                    }
                }
            }
        }
        return s;
    }

    /** JSON pointers of every date-time string leaf the acta writes ("...Z"). */
    static List<String> dateTimePointers(JsonNode node, String at) {
        List<String> out = new ArrayList<>();
        if (node.isObject()) {
            Iterator<Map.Entry<String, JsonNode>> fields = node.fields();
            while (fields.hasNext()) {
                Map.Entry<String, JsonNode> f = fields.next();
                out.addAll(dateTimePointers(f.getValue(), at + "/" + f.getKey()));
            }
        } else if (node.isArray()) {
            for (int i = 0; i < node.size(); i++) {
                out.addAll(dateTimePointers(node.get(i), at + "/" + i));
            }
        } else if (node.isTextual() && node.asText().matches("\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(\\.\\d+)?Z")) {
            out.add(at);
        }
        return out;
    }
}
