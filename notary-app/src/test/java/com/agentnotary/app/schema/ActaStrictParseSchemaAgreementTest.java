package com.agentnotary.app.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.acta.ActaBuilder;
import com.agentnotary.core.acta.ActaCanonical;
import com.agentnotary.core.acta.ActaJson;
import com.agentnotary.core.acta.ActaOfflineVerifier;
import com.agentnotary.core.acta.ActaRecord;
import com.agentnotary.core.ledger.LedgerAccountRef;
import com.agentnotary.core.ledger.LedgerEffect;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.model.RefusalFacts;
import com.agentnotary.core.sign.BcMlDsaSigner;
import com.agentnotary.sdk.FidezSchemas;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.BooleanNode;
import com.fasterxml.jackson.databind.node.DecimalNode;
import com.fasterxml.jackson.databind.node.IntNode;
import com.fasterxml.jackson.databind.node.LongNode;
import com.fasterxml.jackson.databind.node.NullNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * Verifier 2026-10-05 actions A1 + A2, both directions: for every case, the acta schema rejects the document if and
 * only if Java refuses it (parse refusal, format gate refusal, or offline verify FAIL). The type cases are DERIVED
 * from the schemas: every scalar the acta schema (and the schemas it references) types as integer, string, date-time
 * string or boolean, and that is present in one of the three base documents, is rewritten to each shape the schema
 * rejects (and, for integers, to the integral-valued float the schema accepts).
 *
 * <p>2026-10-06, explicit null (asserted; it was only measured before): EVERY position the schema walk reaches in the
 * three documents (scalars, objects, arrays, array items) is also set to JSON null. Where the schema forbids null, the
 * schema rejects and Java must refuse AT PARSE (the null was read as the signed default, 0, and 4 signed actas verified
 * PASS at 082df43). Where the schema allows null, the schema accepts and Java must not refuse at parse or gate (a
 * signed document may then fail its signature, which is the signature at work, not a null refusal). Keys are generated
 * in the test.
 */
class ActaStrictParseSchemaAgreementTest {

    private static final ObjectMapper M = new ObjectMapper();
    private static final KeyPair KEYS = BcMlDsaSigner.generateKeyPair();
    private static final byte[] PUB = KEYS.getPublic().getEncoded();
    private static final Instant NOW = Instant.parse("2026-10-05T18:00:00Z");
    private static final Instant OCC = Instant.parse("2026-10-05T17:59:00Z");
    private static final Instant FROM = Instant.parse("2026-10-01T00:00:00Z");
    private static final Instant UNTIL = Instant.parse("2026-12-31T00:00:00Z");
    private static final Path SCHEMA_DIR = Path.of("..", "schemas", "current");
    private static final Map<String, JsonNode> SCHEMA_FILES = new LinkedHashMap<>();

    private static MandateSnapshot k5() {
        return new MandateSnapshot("m-agree-k5", 1, "pr-agree", 1_000_000L, 5_000_000L, Set.of("USD"),
                Set.of(), Set.of(), null, Set.of(), FROM, UNTIL, Boolean.TRUE, 86_400L, 3_000_000L, 10, 8_000_000L,
                "America/Argentina/Buenos_Aires", 2_000_000L, "CALENDAR_MONTH", null);
    }

    private static ActaRecord payment() {
        ActionEventCore e = new ActionEventCore("payment", "seller-agree", 70_000L, "USD", "rr-p", "in-p", OCC);
        LedgerEffect fx = new LedgerEffect(LedgerAccountRef.principal("pr-agree", "USD"),
                LedgerAccountRef.counterparty("seller-agree", "USD"), 5_000_000L, 4_930_000L, 0L, 70_000L);
        return ActaBuilder.build("acta-5a5a5a5a-0000-4000-8000-0000000000a2", NOW, null, k5(), e, null, null,
                70_000L, fx, 86_400L, ActaCanonical.GENESIS_HASH, 1L, new BcMlDsaSigner(KEYS), true, true,
                "a2".repeat(32), ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, "proposal:agree:payment",
                Boolean.FALSE, 70_000L, 1, 70_000L, 70_000L, null);
    }

    private static ActaRecord refusal() {
        ActionEventCore e = new ActionEventCore(RefusalFacts.ACTION_TYPE, "seller-agree", 0L, "USD", "rr-r", "in-r",
                OCC);
        LedgerEffect none = new LedgerEffect(LedgerAccountRef.principal("pr-agree", "USD"),
                LedgerAccountRef.counterparty("seller-agree", "USD"), 5_000_000L, 5_000_000L, 0L, 0L);
        return ActaBuilder.build("acta-5a5a5a5a-0000-4000-8000-0000000000b2", NOW, null, k5(), e, null, null,
                1_300_000L, none, 86_400L, ActaCanonical.GENESIS_HASH, 1L, new BcMlDsaSigner(KEYS), true, true,
                "b2".repeat(32), ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, "proposal:agree:refusal",
                Boolean.FALSE, 2_400_000L, 3, 3_900_000L, 2_500_000L,
                new RefusalFacts("DAILY_CAP_EXCEEDED", 1_300_000L, "USD", "ledger-ev-agree"));
    }

    /** The payment with the optional objects and list entries filled in, so their typed fields are reachable. Its
     *  signature no longer covers it (offline FAIL), so for this document only the parse and the gate are compared
     *  with the schema; the signed documents carry the receipt-versus-signature cases. */
    private static ObjectNode enriched(ObjectNode signedPayment) throws Exception {
        ObjectNode d = signedPayment.deepCopy();
        d.set("approvalOrNull", M.readTree("{\"approvalId\":\"ap-1\",\"approverId\":\"cfo\","
                + "\"approvedAt\":\"2026-10-05T17:00:00Z\",\"validUntil\":\"2026-10-06T17:00:00Z\","
                + "\"mandateId\":\"m-agree-k5\",\"mandateVersion\":1,\"counterpartyId\":\"seller-agree\","
                + "\"amountMinor\":70000,\"currency\":\"USD\",\"approvalSignatureBase64\":\"QUJD\"}"));
        d.set("railConfirmationOrNull", M.readTree("{\"railTransactionId\":\"rt-1\",\"amountMinor\":70000,"
                + "\"currency\":\"USD\",\"counterpartyId\":\"seller-agree\"}"));
        d.put("railTimestampOrNull", "2026-10-05T17:59:30Z");
        ObjectNode snap = (ObjectNode) d.get("mandateSnapshot");
        snap.put("approvalRequiredThresholdMinor", 500_000L);
        ((ArrayNode) snap.get("counterpartyAllowList")).add("seller-agree");
        ((ArrayNode) snap.get("counterpartyDenyList")).add("bad-seller");
        ((ArrayNode) snap.get("approverAllowList")).add("cfo");
        return d;
    }

    private record Leaf(String doc, String pointer, String kind, JsonNode value, boolean nullable) {
    }

    private static JsonNode schemaFile(String name) {
        return SCHEMA_FILES.computeIfAbsent(name, n -> {
            try {
                return M.readTree(SCHEMA_DIR.resolve(n).toFile());
            } catch (Exception e) {
                throw new IllegalStateException("schema not readable: " + SCHEMA_DIR.resolve(n).toAbsolutePath(), e);
            }
        });
    }

    private static JsonNode deref(JsonNode s) {
        if (s.has("$ref")) {
            String ref = s.get("$ref").asText();
            return schemaFile(ref.substring(ref.lastIndexOf('/') + 1));
        }
        return s;
    }

    private static Set<String> types(JsonNode s) {
        Set<String> t = new HashSet<>();
        JsonNode type = s.path("type");
        if (type.isTextual()) {
            t.add(type.asText());
        }
        type.forEach(x -> t.add(x.asText()));
        return t;
    }

    private static void walk(String docName, JsonNode schema, JsonNode doc, String ptr, List<Leaf> out) {
        JsonNode s = deref(schema);
        if (s.has("anyOf") && !doc.isNull()) {
            for (JsonNode branch : s.get("anyOf")) {
                JsonNode b = deref(branch);
                if (!types(b).equals(Set.of("null"))) {
                    walk(docName, b, doc, ptr, out);
                    return;
                }
            }
        }
        if (doc.isObject()) {
            JsonNode props = s.path("properties");
            List<String> names = new ArrayList<>();
            doc.fieldNames().forEachRemaining(names::add);
            for (String f : names) {
                if (props.has(f)) {
                    walk(docName, props.get(f), doc.get(f), ptr + "/" + f, out);
                }
            }
            return;
        }
        if (doc.isArray()) {
            for (int i = 0; i < doc.size(); i++) {
                walk(docName, s.path("items"), doc.get(i), ptr + "/" + i, out);
            }
            return;
        }
        Set<String> t = types(s);
        String kind = null;
        if (t.contains("integer")) {
            kind = "integer";
        } else if (t.contains("boolean")) {
            kind = "boolean";
        } else if (t.contains("string") || (t.isEmpty() && s.has("enum"))) {
            kind = "date-time".equals(s.path("format").asText()) ? "date-time" : "string";
        }
        if (kind != null) {
            out.add(new Leaf(docName, ptr, kind, doc, t.contains("null")));
        }
    }

    /** A position (object property value or array item) the schema walk reaches, for the explicit-null cases. */
    private record NullTarget(String pointer, String kind, boolean nullable) {
    }

    private static String kindOf(JsonNode s, JsonNode doc) {
        Set<String> t = types(s);
        if (doc.isObject() || t.contains("object")) {
            return "object";
        }
        if (doc.isArray() || t.contains("array")) {
            return "array";
        }
        if (t.contains("integer")) {
            return "integer";
        }
        if (t.contains("boolean")) {
            return "boolean";
        }
        if (t.contains("string") || s.has("enum")) {
            return "date-time".equals(s.path("format").asText()) ? "date-time" : "string";
        }
        return "other";
    }

    /** Every position below the root, with whether its schema (type list or an anyOf null branch) allows null. */
    private static void nullTargets(JsonNode schema, JsonNode doc, String ptr, List<NullTarget> out) {
        JsonNode s = deref(schema);
        boolean nullable = types(s).contains("null");
        if (s.has("anyOf")) {
            JsonNode nonNull = null;
            for (JsonNode branch : s.get("anyOf")) {
                JsonNode b = deref(branch);
                if (types(b).equals(Set.of("null"))) {
                    nullable = true;
                } else if (nonNull == null) {
                    nonNull = b;
                }
            }
            if (nonNull != null) {
                s = nonNull;
            }
        }
        if (!ptr.isEmpty()) {
            out.add(new NullTarget(ptr, kindOf(s, doc), nullable));
        }
        if (doc.isObject()) {
            JsonNode props = s.path("properties");
            List<String> names = new ArrayList<>();
            doc.fieldNames().forEachRemaining(names::add);
            for (String f : names) {
                if (props.has(f)) {
                    nullTargets(props.get(f), doc.get(f), ptr + "/" + f, out);
                }
            }
        } else if (doc.isArray()) {
            for (int i = 0; i < doc.size(); i++) {
                nullTargets(s.path("items"), doc.get(i), ptr + "/" + i, out);
            }
        }
    }

    private static Map<String, JsonNode> rejectedShapes(Leaf l) {
        Map<String, JsonNode> m = new LinkedHashMap<>();
        switch (l.kind()) {
            case "integer" -> {
                long v = l.value().isNull() ? 7L : l.value().asLong();
                m.put("as-string", TextNode.valueOf(Long.toString(v)));
                m.put("non-integral", DecimalNode.valueOf(new BigDecimal(v + ".5")));
                m.put("as-boolean", BooleanNode.TRUE);
            }
            case "string" -> {
                m.put("as-number", IntNode.valueOf(12345));
                m.put("as-boolean", BooleanNode.TRUE);
            }
            case "date-time" -> {
                m.put("as-epoch-number", LongNode.valueOf(1_791_223_200L));
                m.put("as-epoch-string", TextNode.valueOf("1791223200"));
                m.put("as-boolean", BooleanNode.FALSE);
            }
            case "boolean" -> {
                m.put("as-string", TextNode.valueOf(l.value().isNull() ? "true" : l.value().asText()));
                m.put("as-number", IntNode.valueOf(l.value().asBoolean() ? 1 : 0));
            }
            default -> throw new IllegalStateException(l.kind());
        }
        return m;
    }

    private static String set(JsonNode root, String pointer, JsonNode value) {
        JsonNode copy = root.deepCopy();
        int cut = pointer.lastIndexOf('/');
        JsonNode parent = copy.at(pointer.substring(0, cut));
        String last = pointer.substring(cut + 1);
        if (parent.isArray()) {
            ((ArrayNode) parent).set(Integer.parseInt(last), value);
        } else {
            ((ObjectNode) parent).set(last, value);
        }
        return copy.toString();
    }

    private static int schemaViolations(String json) throws Exception {
        return FidezSchemas.violations(FidezSchemas.ACTA, M.readTree(json)).size();
    }

    /** REJECT-PARSE, REJECT-GATE, ACCEPT/FAIL (offline verify failed) or ACCEPT/PASS. */
    private static String java(String json) {
        ActaRecord r;
        try {
            r = ActaJson.fromJson(json);
        } catch (IllegalArgumentException e) {
            String msg = String.valueOf(e.getMessage());
            return "REJECT-PARSE:" + msg.substring(0, Math.min(32, msg.length())).replace('\n', ' ');
        }
        try {
            if (ActaCanonical.formatRejectionReasonOrNull(r) != null) {
                return "REJECT-GATE";
            }
            return ActaOfflineVerifier.verify(r, PUB).overallPass() ? "ACCEPT/PASS" : "ACCEPT/FAIL";
        } catch (RuntimeException e) {
            // Not a PASS, but not a clean refusal either: printed as CRASH so it stays visible (pre-existing).
            return "CRASH:" + e.getClass().getSimpleName();
        }
    }

    private static boolean javaRefuses(String verdict, boolean signedDoc) {
        return verdict.startsWith("REJECT") || verdict.startsWith("CRASH")
                || (signedDoc && verdict.equals("ACCEPT/FAIL"));
    }

    @Test
    void schemaRejectsIfAndOnlyIfJavaRefuses() throws Exception {
        assertTrue(Files.isRegularFile(SCHEMA_DIR.resolve(FidezSchemas.ACTA)), "schemas readable from "
                + SCHEMA_DIR.toAbsolutePath());
        ObjectNode pay = (ObjectNode) M.readTree(ActaJson.toJson(payment()));
        ObjectNode ref = (ObjectNode) M.readTree(ActaJson.toJson(refusal()));
        Map<String, ObjectNode> docs = new LinkedHashMap<>();
        docs.put("payment", pay);
        docs.put("refusal", ref);
        docs.put("enriched", enriched(pay));

        List<String> disagreements = new ArrayList<>();
        int cases = 0;
        int nullDisagreements = 0;
        // Preconditions and the A1 cases.
        for (Map.Entry<String, ObjectNode> d : docs.entrySet()) {
            String json = d.getValue().toString();
            assertEquals(0, schemaViolations(json), "precondition: base document " + d.getKey() + " is schema-valid");
            String j = java(json);
            assertTrue(d.getKey().equals("enriched") ? j.startsWith("ACCEPT") : j.equals("ACCEPT/PASS"),
                    "precondition: base document " + d.getKey() + " accepted by Java, got " + j);
        }
        Map<String, String> a1 = new LinkedHashMap<>();
        ObjectNode payRefusalNull = pay.deepCopy();
        payRefusalNull.putNull("refusal");
        a1.put("A1 payment + refusal:null", payRefusalNull.toString());
        ObjectNode refRefusalNull = ref.deepCopy();
        refRefusalNull.putNull("refusal");
        a1.put("A1 refusal acta, refusal object -> null", refRefusalNull.toString());
        ObjectNode payRefusalObject = pay.deepCopy();
        payRefusalObject.set("refusal", ref.get("refusal").deepCopy());
        a1.put("A1 payment + refusal object", payRefusalObject.toString());
        a1.put("A1 control genuine payment", pay.toString());
        a1.put("A1 control genuine refusal", ref.toString());
        for (Map.Entry<String, String> c : a1.entrySet()) {
            int sv = schemaViolations(c.getValue());
            String j = java(c.getValue());
            boolean agree = (sv > 0) == javaRefuses(j, true);
            cases++;
            System.out.println("AGREE|" + agree + "|" + c.getKey() + "|schema=" + sv + "|java=" + j);
            if (!agree) {
                disagreements.add(c.getKey() + " schema=" + sv + " java=" + j);
            }
        }

        Map<String, Integer> kinds = new LinkedHashMap<>();
        Set<String> leafPaths = new java.util.TreeSet<>();
        Map<String, Integer> nullKinds = new LinkedHashMap<>();
        Set<String> nullPaths = new java.util.TreeSet<>();
        List<String> nullNotRefusedAtParse = new ArrayList<>();
        for (Map.Entry<String, ObjectNode> d : docs.entrySet()) {
            List<Leaf> leaves = new ArrayList<>();
            walk(d.getKey(), schemaFile(FidezSchemas.ACTA), d.getValue(), "", leaves);
            boolean signed = !d.getKey().equals("enriched");
            for (Leaf l : leaves) {
                kinds.merge(l.kind(), 1, Integer::sum);
                leafPaths.add(l.pointer().replaceAll("/\\d+", "/[]") + " (" + l.kind() + ")");
                Map<String, JsonNode> shapes = rejectedShapes(l);
                if (l.kind().equals("integer") && !l.value().isNull()) {
                    shapes.put("integral-float", DecimalNode.valueOf(new BigDecimal(l.value().asLong() + ".0")));
                }
                for (Map.Entry<String, JsonNode> s : shapes.entrySet()) {
                    String json = set(d.getValue(), l.pointer(), s.getValue());
                    int sv = schemaViolations(json);
                    String j = java(json);
                    boolean agree = (sv > 0) == javaRefuses(j, signed);
                    cases++;
                    String label = d.getKey() + " " + l.pointer() + " " + s.getKey();
                    System.out.println("AGREE|" + agree + "|" + label + "|schema=" + sv + "|java=" + j);
                    if (!agree) {
                        disagreements.add(label + " schema=" + sv + " java=" + j);
                    }
                }
            }
            // Explicit null, every reached position (2026-10-06).
            List<NullTarget> targets = new ArrayList<>();
            nullTargets(schemaFile(FidezSchemas.ACTA), d.getValue(), "", targets);
            for (NullTarget t : targets) {
                String json = set(d.getValue(), t.pointer(), NullNode.getInstance());
                int sv = schemaViolations(json);
                String j = java(json);
                // Non-nullable: the same comparison as the type cases. Nullable: parse and gate level only.
                boolean agree = (sv > 0) == javaRefuses(j, signed && !t.nullable());
                cases++;
                nullKinds.merge(t.nullable() ? "nullable-control" : t.kind(), 1, Integer::sum);
                nullPaths.add(t.pointer().replaceAll("/\\d+", "/[]") + " (" + t.kind()
                        + (t.nullable() ? ", nullable" : "") + ")");
                String label = d.getKey() + " " + t.pointer() + " null";
                System.out.println("NULL|" + agree + "|" + label + "|schema=" + sv + "|java=" + j);
                if (!agree) {
                    nullDisagreements++;
                    disagreements.add(label + " schema=" + sv + " java=" + j);
                }
                if (!t.nullable() && !j.startsWith("REJECT-PARSE")) {
                    nullNotRefusedAtParse.add(label + " java=" + j);
                }
            }
        }
        System.out.println("LEAF-PATHS|" + leafPaths.size() + "|" + leafPaths);
        System.out.println("NULL-PATHS|" + nullPaths.size() + "|" + nullPaths);
        System.out.println("SUMMARY|cases=" + cases + "|disagreements=" + disagreements.size() + "|kinds=" + kinds
                + "|null-kinds=" + nullKinds + "|null-disagreements=" + nullDisagreements
                + "|non-nullable-null-not-refused-at-parse=" + nullNotRefusedAtParse.size());
        writeCliFixtures(pay, ref);
        assertTrue(kinds.getOrDefault("integer", 0) >= 20 && kinds.getOrDefault("string", 0) >= 20
                && kinds.getOrDefault("date-time", 0) >= 5 && kinds.getOrDefault("boolean", 0) >= 4,
                "anti-inert: the schema walk must reach every kind, got " + kinds);
        assertTrue(nullKinds.getOrDefault("integer", 0) >= 20 && nullKinds.getOrDefault("string", 0) >= 20
                && nullKinds.getOrDefault("date-time", 0) >= 5 && nullKinds.getOrDefault("boolean", 0) >= 4
                && nullKinds.getOrDefault("object", 0) >= 5 && nullKinds.getOrDefault("array", 0) >= 4
                && nullKinds.getOrDefault("nullable-control", 0) >= 5,
                "anti-inert: the null cases must reach every kind and both directions, got " + nullKinds);
        assertTrue(nullNotRefusedAtParse.isEmpty(), nullNotRefusedAtParse.size()
                + " explicit nulls on non-nullable positions were not refused at parse: " + nullNotRefusedAtParse);
        assertTrue(disagreements.isEmpty(), disagreements.size() + " of " + cases + " cases disagree: "
                + disagreements);
    }

    // ------------------------------------------------------------------ 2026-10-06: verifier actions A1-A4, via A6

    private static final String RAW = "@@A6_RAW_NUMBER@@";
    private static final java.util.concurrent.atomic.AtomicInteger SCHEMA_THREW =
            new java.util.concurrent.atomic.AtomicInteger();
    private static final java.util.concurrent.ExecutorService BOUNDED =
            java.util.concurrent.Executors.newCachedThreadPool(r -> {
                Thread t = new Thread(r, "a6-bounded-java-verdict");
                t.setDaemon(true);
                return t;
            });

    /** A signed v4 payment with a rail confirmation, a human approval and every uniqueItems list non-empty (the
     *  verifier's cross-check DANGER rows for duplicates and approval/rail date-times were on such a document). */
    private static ActaRecord v4RailApproval() {
        MandateSnapshot m = new MandateSnapshot("m-agree-v4", 2, "pr-agree", 900_000L, 4_000_000L, Set.of("USD", "EUR"),
                Set.of("seller-agree", "other-agree"), Set.of("bad-agree"), 50_000L, Set.of("cfo"), FROM, UNTIL,
                null, null, null, null, null, null, null, null, null);
        ActionEventCore e = new ActionEventCore("payment", "seller-agree", 70_000L, "USD", "rr-v4", "in-v4", OCC);
        com.agentnotary.core.model.RailConfirmation rail =
                new com.agentnotary.core.model.RailConfirmation("rt-v4", 70_000L, "USD", "seller-agree");
        com.agentnotary.core.model.HumanApproval approval = new com.agentnotary.core.model.HumanApproval("ap-v4", "cfo",
                Instant.parse("2026-10-05T17:00:00Z"), Instant.parse("2026-10-06T17:00:00Z"), "m-agree-v4", 2,
                "seller-agree", 70_000L, "USD", "QUJD");
        LedgerEffect fx = new LedgerEffect(LedgerAccountRef.principal("pr-agree", "USD"),
                LedgerAccountRef.counterparty("seller-agree", "USD"), 5_000_000L, 4_930_000L, 0L, 70_000L);
        return ActaBuilder.build("acta-5a5a5a5a-0000-4000-8000-0000000000c4", NOW, Instant.parse("2026-10-05T17:59:30Z"),
                m, e, rail, approval, 70_000L, fx, 86_400L, ActaCanonical.GENESIS_HASH, 1L, new BcMlDsaSigner(KEYS),
                true, true, "c4".repeat(32), ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, "proposal:agree:v4",
                null, null, null, null, null, null);
    }

    private static JsonNode objectBranch(JsonNode schema) {
        JsonNode s = deref(schema);
        if (s.has("anyOf")) {
            for (JsonNode branch : s.get("anyOf")) {
                JsonNode b = deref(branch);
                if (!types(b).equals(Set.of("null"))) {
                    return b;
                }
            }
        }
        return s;
    }

    /** Every {object pointer, key present there, "required" (the schema's own required list) or "optional"}. */
    private static void presentKeys(JsonNode schema, JsonNode doc, String ptr, List<String[]> out) {
        JsonNode s = objectBranch(schema);
        if (doc.isObject()) {
            Set<String> required = new HashSet<>();
            s.path("required").forEach(r -> required.add(r.asText()));
            JsonNode props = s.path("properties");
            List<String> names = new ArrayList<>();
            doc.fieldNames().forEachRemaining(names::add);
            for (String f : names) {
                out.add(new String[] {ptr, f, required.contains(f) ? "required" : "optional"});
                if (props.has(f)) {
                    presentKeys(props.get(f), doc.get(f), ptr + "/" + f, out);
                }
            }
        } else if (doc.isArray()) {
            for (int i = 0; i < doc.size(); i++) {
                presentKeys(s.path("items"), doc.get(i), ptr + "/" + i, out);
            }
        }
    }

    private static boolean schemaRejects(String json) {
        try {
            return schemaViolations(json) > 0;
        } catch (Exception e) {
            SCHEMA_THREW.incrementAndGet();   // the validator could not read it at all: counted, printed in SUMMARY-A6
            return true;
        }
    }

    /** java(json) on a daemon thread, abandoned after the bound: a hang is a verdict ("HUNG"), not a stuck build. */
    private static String javaWithin(String json, long millis) {
        java.util.concurrent.Future<String> f = BOUNDED.submit(() -> java(json));
        try {
            return f.get(millis, java.util.concurrent.TimeUnit.MILLISECONDS);
        } catch (java.util.concurrent.TimeoutException e) {
            f.cancel(true);
            return "HUNG>" + millis + "ms";
        } catch (Exception e) {
            return "CRASH:" + e.getClass().getSimpleName();
        }
    }

    /**
     * Verifier 2026-10-06 (_verifier-fidez-strict-parsing-2026-10-06) actions A1-A4, asserted here as action A6: four
     * classes the type and null cases above never generate. On three SIGNED documents (payment v5, refusal v5 and a v4
     * payment with rail confirmation and approval): every present key removed (absent-key), the first item of every
     * uniqueItems list duplicated (duplicate-item), every date-time leaf rewritten to RFC 3339 and non-RFC 3339 offset
     * forms (offset), every integer leaf set to 1e100000000 (huge-exponent, bounded at 2 s per case). The schema
     * rejects iff Java refuses; a schema-required key that is absent, a duplicate item, a non-RFC 3339 offset and a
     * huge exponent must be refused AT PARSE; removing an optional key that the schema still accepts may fail the
     * signature (the value changed), which is counted as signature-at-work, not as a disagreement.
     */
    @Test
    void absentKeysDuplicateItemsOffsetsAndHugeExponentsAgree() throws Exception {
        Map<String, ObjectNode> docs = new LinkedHashMap<>();
        docs.put("payment", (ObjectNode) M.readTree(ActaJson.toJson(payment())));
        docs.put("refusal", (ObjectNode) M.readTree(ActaJson.toJson(refusal())));
        docs.put("v4-rail-approval", (ObjectNode) M.readTree(ActaJson.toJson(v4RailApproval())));
        List<String> uniqueLists = new ArrayList<>();
        schemaFile("fidez-mandate-snapshot.schema.json").path("properties").fields().forEachRemaining(f -> {
            if (f.getValue().path("uniqueItems").asBoolean(false)) {
                uniqueLists.add(f.getKey());
            }
        });
        List<String> disagreements = new ArrayList<>();
        List<String> notRefusedAtParse = new ArrayList<>();
        Map<String, Integer> classes = new LinkedHashMap<>();
        int signatureAtWork = 0;
        boolean hung = false;
        for (Map.Entry<String, ObjectNode> d : docs.entrySet()) {
            ObjectNode doc = d.getValue();
            assertEquals(0, schemaViolations(doc.toString()), "precondition: " + d.getKey() + " is schema-valid");
            assertEquals("ACCEPT/PASS", java(doc.toString()), "precondition: " + d.getKey() + " verifies PASS");
            Map<String, String[]> cases = new LinkedHashMap<>();   // label -> {class, json, must refuse at parse}
            List<String[]> keys = new ArrayList<>();
            presentKeys(schemaFile(FidezSchemas.ACTA), doc, "", keys);
            for (String[] k : keys) {
                ObjectNode copy = doc.deepCopy();
                ((ObjectNode) (k[0].isEmpty() ? copy : copy.at(k[0]))).remove(k[1]);
                boolean required = k[2].equals("required");
                cases.put(d.getKey() + " " + k[0] + "/" + k[1] + " absent", new String[] {
                        required ? "absent-required" : "absent-optional", copy.toString(),
                        // no version key: the format gate refuses it by name (pre-existing contract), not the parse
                        String.valueOf(required && !(k[0].isEmpty() && k[1].equals("actaFormatVersion")))});
            }
            for (String list : uniqueLists) {
                JsonNode items = doc.path("mandateSnapshot").path(list);
                if (items.isArray() && items.size() > 0) {
                    ObjectNode copy = doc.deepCopy();
                    ((ArrayNode) copy.get("mandateSnapshot").get(list)).add(items.get(0).deepCopy());
                    cases.put(d.getKey() + " /mandateSnapshot/" + list + " duplicate-first-item",
                            new String[] {"duplicate-item", copy.toString(), "true"});
                }
            }
            List<Leaf> leaves = new ArrayList<>();
            walk(d.getKey(), schemaFile(FidezSchemas.ACTA), doc, "", leaves);
            for (Leaf l : leaves) {
                if (l.kind().equals("date-time") && l.value().isTextual() && l.value().asText().endsWith("Z")) {
                    String z = l.value().asText();
                    String stem = z.substring(0, z.length() - 1);
                    Map<String, String> variants = new LinkedHashMap<>();
                    for (String off : List.of("+00:00", "+0000", "+00", "-00:00", "", "+00:00:00")) {
                        variants.put("offset" + (off.isEmpty() ? "-none" : off), stem + off);
                    }
                    variants.put("offset+01:00-same-instant", java.time.format.DateTimeFormatter.ISO_OFFSET_DATE_TIME
                            .format(Instant.parse(z).atOffset(java.time.ZoneOffset.ofHours(1))));
                    for (Map.Entry<String, String> v : variants.entrySet()) {
                        cases.put(d.getKey() + " " + l.pointer() + " " + v.getKey(), new String[] {"offset",
                                set(doc, l.pointer(), TextNode.valueOf(v.getValue())), "if-schema-rejects"});
                    }
                }
            }
            for (Leaf l : leaves) {
                if (l.kind().equals("integer") && !l.value().isNull()) {
                    cases.put(d.getKey() + " " + l.pointer() + " 1e100000000", new String[] {"huge-exponent",
                            set(doc, l.pointer(), TextNode.valueOf(RAW)).replace("\"" + RAW + "\"", "1e100000000"),
                            "true"});
                }
            }
            for (Map.Entry<String, String[]> c : cases.entrySet()) {
                String cls = c.getValue()[0];
                String json = c.getValue()[1];
                if (cls.equals("huge-exponent") && hung) {
                    continue;   // one hang is the verdict; do not pile up threads that cannot be interrupted
                }
                boolean schemaRejects = schemaRejects(json);
                String j = cls.equals("huge-exponent") ? javaWithin(json, 2_000) : java(json);
                hung |= j.startsWith("HUNG");
                classes.merge(cls, 1, Integer::sum);
                boolean agree = schemaRejects == javaRefuses(j, true);
                if (!agree && !schemaRejects && cls.equals("absent-optional") && j.equals("ACCEPT/FAIL")) {
                    agree = true;
                    signatureAtWork++;
                }
                boolean mustRefuseAtParse = c.getValue()[2].equals("true")
                        || (c.getValue()[2].equals("if-schema-rejects") && schemaRejects);
                System.out.println("A6|" + agree + "|" + cls + "|" + c.getKey() + "|schemaRejects=" + schemaRejects
                        + "|java=" + j);
                if (!agree) {
                    disagreements.add(c.getKey() + " schemaRejects=" + schemaRejects + " java=" + j);
                }
                if (mustRefuseAtParse && !j.startsWith("REJECT-PARSE")) {
                    notRefusedAtParse.add(c.getKey() + " java=" + j);
                }
            }
        }
        System.out.println("SUMMARY-A6|classes=" + classes + "|disagreements=" + disagreements.size()
                + "|not-refused-at-parse=" + notRefusedAtParse.size() + "|signature-at-work=" + signatureAtWork
                + "|schema-threw=" + SCHEMA_THREW.get() + "|hung=" + hung);
        assertTrue(notRefusedAtParse.isEmpty(), notRefusedAtParse.size() + " cases were not refused at parse: "
                + notRefusedAtParse);
        assertTrue(disagreements.isEmpty(), disagreements.size() + " cases disagree: " + disagreements);
        assertTrue(classes.getOrDefault("absent-required", 0) >= 70 && classes.getOrDefault("absent-optional", 0) >= 5
                && classes.getOrDefault("duplicate-item", 0) >= 4 && classes.getOrDefault("offset", 0) >= 60
                && classes.getOrDefault("huge-exponent", 0) >= 20, "anti-inert: every class must be reached, got "
                + classes);
    }

    // ------------------------------------------------------------------ 2026-10-12: T-FZ-01, verifier actions A1-A4

    /** The canonical date-time pattern every `format: date-time` property of the acta-reachable schemas carries
     *  (verifier 2026-10-06 A2): ActaJson's RFC 3339 grammar (T or t, Z or z or a +hh:mm / -hh:mm offset, -00:00
     *  refused), anchored at both ends so neither a space separator nor a leading or trailing whitespace passes. */
    private static final String CANONICAL_DATE_TIME_PATTERN =
            "^[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt]([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\\.[0-9]+)?([Zz]|\\+[0-9]{2}:[0-9]{2}|-(?!00:00)[0-9]{2}:[0-9]{2})(?![\\s\\S])";

    private static final List<String> ACTA_REACHABLE_SCHEMAS = List.of("fidez-acta.schema.json",
            "fidez-action-event-core.schema.json", "fidez-mandate-snapshot.schema.json",
            "fidez-human-approval.schema.json", "fidez-rail-confirmation.schema.json",
            "fidez-ledger-effect.schema.json");

    /** The schema's verdict through the DEPLOYED parse (FidezSchemas.parse, exact decimals), as a word. */
    private static String deployedSchemaVerdict(String json) {
        java.util.concurrent.Future<String> f = BOUNDED.submit(() -> FidezSchemas.violations(FidezSchemas.ACTA, json)
                .isEmpty() ? "ACCEPT" : "REJECT");
        try {
            return f.get(5_000, java.util.concurrent.TimeUnit.MILLISECONDS);   // a hang is a verdict, not a stuck build
        } catch (java.util.concurrent.TimeoutException e) {
            f.cancel(true);
            return "HUNG";
        } catch (Exception e) {
            return "THREW:" + e.getClass().getSimpleName();
        }
    }

    /** Java's parse verdict as a NAME: the refusal code, ACCEPTED-AT-PARSE, or HUNG / CRASH (bounded at 2 s). */
    private static String javaParseVerdict(String json) {
        java.util.concurrent.Future<String> f = BOUNDED.submit(() -> {
            try {
                ActaJson.fromJson(json);
                return "ACCEPTED-AT-PARSE";
            } catch (IllegalArgumentException e) {
                String m = String.valueOf(e.getMessage());
                int colon = m.indexOf(':');
                return colon > 0 ? m.substring(0, colon) : m;
            }
        });
        try {
            return f.get(2_000, java.util.concurrent.TimeUnit.MILLISECONDS);
        } catch (java.util.concurrent.TimeoutException e) {
            f.cancel(true);
            return "HUNG";
        } catch (Exception e) {
            return "CRASH:" + e.getClass().getSimpleName();
        }
    }

    private static Map<String, ObjectNode> signedDocs() throws Exception {
        Map<String, ObjectNode> docs = new LinkedHashMap<>();
        docs.put("payment", (ObjectNode) M.readTree(ActaJson.toJson(payment())));
        docs.put("refusal", (ObjectNode) M.readTree(ActaJson.toJson(refusal())));
        docs.put("v4-rail-approval", (ObjectNode) M.readTree(ActaJson.toJson(v4RailApproval())));
        return docs;
    }

    /**
     * A1 + A2 + A3 (verifier 2026-10-06, hardening report ACTIONS A1-A3). The five spellings the first A6 never
     * generated, each asserted schema verdict == Java verdict, BOTH ways: a number beyond int64 (1e19,
     * 9223372036854775808, one below the int64 minimum), an exponent that is a fraction (1e-100000000, which a
     * binary-double reader reads as 0), a date-time with a space separator, with a trailing space, and with a leading
     * or trailing control whitespace. The refused side must carry the NAMED reason (TYPE_MISMATCH / DATE_TIME_FORMAT);
     * the accept side (the same value spelled with a fraction, the int64 and int32 maxima, the same instant at +01:00)
     * must be accepted by both, so a schema that refuses everything is not mistaken for agreement.
     */
    @Test
    void int64BoundsFractionExponentAndDateTimeSeparatorAndWhitespaceAgree() throws Exception {
        List<String> disagreements = new ArrayList<>();
        Map<String, Integer> bothRefuse = new LinkedHashMap<>();
        Map<String, Integer> bothAccept = new LinkedHashMap<>();
        List<String> javaStricter = new ArrayList<>();
        int int32Discovered = 0;
        for (Map.Entry<String, ObjectNode> d : signedDocs().entrySet()) {
            ObjectNode doc = d.getValue();
            assertEquals("ACCEPT", deployedSchemaVerdict(doc.toString()), "precondition: " + d.getKey());
            assertEquals("ACCEPT/PASS", java(doc.toString()), "precondition: " + d.getKey());
            List<Leaf> leaves = new ArrayList<>();
            walk(d.getKey(), schemaFile(FidezSchemas.ACTA), doc, "", leaves);
            for (Leaf l : leaves) {
                if (l.kind().equals("integer") && l.value().isIntegralNumber()) {
                    String label = d.getKey() + " " + l.pointer();
                    for (String raw : List.of("1e19", "9223372036854775808", "-9223372036854775809",
                            "1e100000000", "1e-100000000")) {
                        String json = set(doc, l.pointer(), TextNode.valueOf(RAW)).replace("\"" + RAW + "\"", raw);
                        String schema = deployedSchemaVerdict(json);
                        String java = javaParseVerdict(json);
                        String cls = raw.equals("1e-100000000") ? "fraction-exponent" : "beyond-int64";
                        boolean ok = schema.equals("REJECT") && java.equals(ActaJson.TYPE_MISMATCH_CODE);
                        System.out.println("A1A3|" + ok + "|" + cls + "|" + label + " <- " + raw + "|schema=" + schema
                                + "|java=" + java);
                        if (ok) {
                            bothRefuse.merge(cls, 1, Integer::sum);
                        } else {
                            disagreements.add(label + " <- " + raw + " schema=" + schema + " java=" + java);
                        }
                    }
                    // Java stricter than the schema is the class under repair: an int32 field must stop at 2^31.
                    String over32 = set(doc, l.pointer(), TextNode.valueOf(RAW)).replace("\"" + RAW + "\"", "2147483648");
                    String javaOver32 = javaParseVerdict(over32);
                    if (!javaOver32.equals("ACCEPTED-AT-PARSE")) {
                        int32Discovered++;
                        String schemaOver32 = deployedSchemaVerdict(over32);
                        System.out.println("A1A3|" + schemaOver32.equals("REJECT") + "|int32-field|" + label
                                + " <- 2147483648|schema=" + schemaOver32 + "|java=" + javaOver32);
                        if (!schemaOver32.equals("REJECT")) {
                            javaStricter.add(label + " <- 2147483648 schema=" + schemaOver32 + " java=" + javaOver32);
                        }
                    }
                    // accept side: the same value spelled with a zero fraction is an integer to both
                    String spelled = set(doc, l.pointer(), TextNode.valueOf(RAW)).replace("\"" + RAW + "\"",
                            l.value().asText() + ".0");
                    String sSchema = deployedSchemaVerdict(spelled);
                    String sJava = javaParseVerdict(spelled);
                    if (sSchema.equals("ACCEPT") && sJava.equals("ACCEPTED-AT-PARSE")) {
                        bothAccept.merge("integer-spelled-with-fraction", 1, Integer::sum);
                    } else {
                        disagreements.add(label + " <- " + l.value().asText() + ".0 schema=" + sSchema + " java=" + sJava);
                    }
                }
                if (l.kind().equals("date-time") && l.value().isTextual()) {
                    String z = l.value().asText();
                    String label = d.getKey() + " " + l.pointer();
                    Map<String, String> bad = new LinkedHashMap<>();
                    bad.put("space-separator", z.replace('T', ' '));
                    bad.put("trailing-space", z + " ");
                    bad.put("leading-space", " " + z);
                    bad.put("trailing-newline", z + "\n");
                    bad.put("trailing-tab", z + "\t");
                    for (Map.Entry<String, String> v : bad.entrySet()) {
                        String json = set(doc, l.pointer(), TextNode.valueOf(v.getValue()));
                        String schema = deployedSchemaVerdict(json);
                        String java = javaParseVerdict(json);
                        boolean ok = schema.equals("REJECT") && java.equals(ActaJson.DATE_TIME_FORMAT_CODE);
                        System.out.println("A1A3|" + ok + "|date-time-" + v.getKey() + "|" + label + "|schema=" + schema
                                + "|java=" + java);
                        if (ok) {
                            bothRefuse.merge("date-time-" + v.getKey(), 1, Integer::sum);
                        } else {
                            disagreements.add(label + " " + v.getKey() + " schema=" + schema + " java=" + java);
                        }
                    }
                    String same = set(doc, l.pointer(), TextNode.valueOf(java.time.format.DateTimeFormatter
                            .ISO_OFFSET_DATE_TIME.format(Instant.parse(z).atOffset(java.time.ZoneOffset.ofHours(1)))));
                    String okSchema = deployedSchemaVerdict(same);
                    String okJava = javaParseVerdict(same);
                    if (okSchema.equals("ACCEPT") && okJava.equals("ACCEPTED-AT-PARSE")) {
                        bothAccept.merge("date-time-same-instant-at-plus-01:00", 1, Integer::sum);
                    } else {
                        disagreements.add(label + " +01:00 schema=" + okSchema + " java=" + okJava);
                    }
                }
            }
            // boundary values both accept at parse (the signature then fails: that is the value changing, not a parse)
            for (String[] b : new String[][] {{"/cumulativeDayTotalMinorIncludingThis", "9223372036854775807"},
                    {"/mandateSnapshot/version", "2147483647"}}) {
                if (doc.at(b[0]).isMissingNode()) {
                    continue;
                }
                String json = set(doc, b[0], TextNode.valueOf(RAW)).replace("\"" + RAW + "\"", b[1]);
                String schema = deployedSchemaVerdict(json);
                String java = javaParseVerdict(json);
                System.out.println("A1A3|" + (schema.equals("ACCEPT") && java.equals("ACCEPTED-AT-PARSE"))
                        + "|boundary-maximum|" + d.getKey() + " " + b[0] + " <- " + b[1] + "|schema=" + schema + "|java=" + java);
                if (schema.equals("ACCEPT") && java.equals("ACCEPTED-AT-PARSE")) {
                    bothAccept.merge("boundary-maximum", 1, Integer::sum);
                } else {
                    disagreements.add(d.getKey() + " " + b[0] + " <- " + b[1] + " schema=" + schema + " java=" + java);
                }
            }
        }
        System.out.println("SUMMARY-A1A3|bothRefuse=" + bothRefuse + "|bothAccept=" + bothAccept + "|int32Fields="
                + int32Discovered + "|javaStricterThanSchema=" + javaStricter.size() + "|disagreements="
                + disagreements.size());
        assertTrue(javaStricter.isEmpty(), "Java refuses at parse what the schema accepts: " + javaStricter);
        assertTrue(disagreements.isEmpty(), disagreements.size() + " cases disagree: " + disagreements);
        assertTrue(bothRefuse.getOrDefault("beyond-int64", 0) >= 60 && bothRefuse.getOrDefault("fraction-exponent", 0) >= 20
                && bothRefuse.getOrDefault("date-time-space-separator", 0) >= 4
                && bothRefuse.getOrDefault("date-time-trailing-space", 0) >= 4
                && bothRefuse.getOrDefault("date-time-trailing-newline", 0) >= 4
                && bothAccept.getOrDefault("integer-spelled-with-fraction", 0) >= 20
                && bothAccept.getOrDefault("date-time-same-instant-at-plus-01:00", 0) >= 4
                && bothAccept.getOrDefault("boundary-maximum", 0) >= 3 && int32Discovered >= 3,
                "anti-inert: both outcomes of every class must be reached, got refuse=" + bothRefuse + " accept="
                        + bothAccept + " int32=" + int32Discovered);
    }

    /** A2, structural: every `format: date-time` of the acta-reachable schemas carries the canonical pattern, so a
     *  validator that treats `format` as an annotation (or accepts the RFC 3339 note forms) still refuses them. */
    @Test
    void everyDateTimeOfTheActaSchemasCarriesTheCanonicalPattern() {
        List<String> missing = new ArrayList<>();
        int seen = 0;
        for (String file : ACTA_REACHABLE_SCHEMAS) {
            List<JsonNode> stack = new ArrayList<>(List.of(schemaFile(file)));
            while (!stack.isEmpty()) {
                JsonNode n = stack.remove(stack.size() - 1);
                if (n.isObject() && "date-time".equals(n.path("format").asText())) {
                    seen++;
                    if (!CANONICAL_DATE_TIME_PATTERN.equals(n.path("pattern").asText(null))) {
                        missing.add(file + " " + n);
                    }
                }
                n.forEach(stack::add);
            }
        }
        assertTrue(seen >= 8, "anti-inert: the walk must reach the date-time properties, saw " + seen);
        assertTrue(missing.isEmpty(), missing.size() + " date-time properties lack the canonical pattern: " + missing);
    }

    /** A1, structural: every `type: integer` of the acta-reachable schemas is bounded (int64, or int32 where Java
     *  reads an int), so the bound is stated in the schema and not only in the parser. */
    @Test
    void everyIntegerOfTheActaSchemasStatesAnInt64OrInt32Bound() {
        List<String> unbounded = new ArrayList<>();
        int seen = 0;
        for (String file : ACTA_REACHABLE_SCHEMAS) {
            List<JsonNode> stack = new ArrayList<>(List.of(schemaFile(file)));
            while (!stack.isEmpty()) {
                JsonNode n = stack.remove(stack.size() - 1);
                if (n.isObject() && types(n).contains("integer")) {
                    seen++;
                    boolean hasMax = n.has("maximum") && n.get("maximum").canConvertToLong();
                    boolean hasMin = n.has("minimum") && n.get("minimum").canConvertToLong();
                    if (!hasMax || !hasMin) {
                        unbounded.add(file + " " + n);
                    }
                }
                n.forEach(stack::add);
            }
        }
        assertTrue(seen >= 20, "anti-inert: the walk must reach the integer properties, saw " + seen);
        assertTrue(unbounded.isEmpty(), unbounded.size() + " integer properties lack a stated bound: " + unbounded);
    }

    /**
     * A4 (verifier 2026-10-06): when event.actionType is "refusal" the acta must carry the refusal object. Both ways,
     * on signed documents: the refusal with its object removed is refused by the schema AND by Java at the format gate
     * with the named reason ACTA_REFUSAL_OBJECT_MISSING (before this, the schema accepted it under a four-controls
     * mandate and only the signature caught it); the intact refusal, and a payment that has no refusal object, are
     * accepted by both and verify PASS.
     */
    @Test
    void aRefusalEventWithoutTheRefusalObjectIsRefusedByTheSchemaAndByJavaWithANamedReason() throws Exception {
        Map<String, ObjectNode> docs = signedDocs();
        ObjectNode refusalDoc = docs.get("refusal");
        assertTrue(refusalDoc.has("refusal"), "precondition: the refusal acta carries its object");
        ObjectNode bare = refusalDoc.deepCopy();
        bare.remove("refusal");
        // fires: the object removed
        assertEquals("REJECT", deployedSchemaVerdict(bare.toString()), "fires: schema refuses a refusal event without the object");
        String verdict = java(bare.toString());
        assertEquals("REJECT-GATE", verdict, "fires: Java refuses at the format gate");
        String reason = ActaCanonical.formatRejectionReasonOrNull(ActaJson.fromJson(bare.toString()));
        assertTrue(reason != null && reason.contains(ActaCanonical.REFUSAL_OBJECT_MISSING_CODE), "named reason: " + reason);
        // does not fire: the intact refusal and a payment (which never carries one) are accepted by both
        assertEquals("ACCEPT", deployedSchemaVerdict(refusalDoc.toString()));
        assertEquals("ACCEPT/PASS", java(refusalDoc.toString()));
        assertEquals("ACCEPT", deployedSchemaVerdict(docs.get("payment").toString()));
        assertEquals("ACCEPT/PASS", java(docs.get("payment").toString()));
        assertEquals("ACCEPT", deployedSchemaVerdict(docs.get("v4-rail-approval").toString()));
        // the same event type spelled on a payment acta (v5, four controls) with no refusal object: refused by both
        ObjectNode asRefusalType = docs.get("payment").deepCopy();
        ((ObjectNode) asRefusalType.get("event")).put("actionType", RefusalFacts.ACTION_TYPE);
        assertEquals("REJECT", deployedSchemaVerdict(asRefusalType.toString()), "fires: refusal-typed event, no object");
        assertEquals("REJECT-GATE", java(asRefusalType.toString()), "fires: refusal-typed event, no object");
    }

    /** Optional: when FIDEZ_A1A2_FIXTURES_DIR is set, write the CLI fixtures (public key only). */
    private static void writeCliFixtures(ObjectNode pay, ObjectNode ref) throws Exception {
        String dir = System.getenv("FIDEZ_A1A2_FIXTURES_DIR");
        if (dir == null || dir.isBlank()) {
            return;
        }
        Path out = Path.of(dir);
        Files.createDirectories(out);
        ObjectNode refusalNull = pay.deepCopy();
        refusalNull.putNull("refusal");
        Files.writeString(out.resolve("payment-genuine.json"), pay.toString(), StandardCharsets.UTF_8);
        Files.writeString(out.resolve("payment-refusal-null.json"), refusalNull.toString(), StandardCharsets.UTF_8);
        Files.writeString(out.resolve("payment-amount-70000.5.json"),
                set(pay, "/event/amountMinor", DecimalNode.valueOf(new BigDecimal("70000.5"))), StandardCharsets.UTF_8);
        Files.writeString(out.resolve("payment-amount-string-70000.json"),
                set(pay, "/event/amountMinor", TextNode.valueOf("70000")), StandardCharsets.UTF_8);
        Files.writeString(out.resolve("refusal-amount-1300000.5.json"),
                set(ref, "/refusal/attemptedAmountMinor", DecimalNode.valueOf(new BigDecimal("1300000.5"))),
                StandardCharsets.UTF_8);
        // 2026-10-06: the 4 signed actas whose 0 replaced by null verified PASS at 082df43, plus the genuine refusal.
        Files.writeString(out.resolve("refusal-genuine.json"), ref.toString(), StandardCharsets.UTF_8);
        Files.writeString(out.resolve("payment-creditPreBalance-null.json"),
                set(pay, "/ledgerEffect/creditPreBalanceMinor", NullNode.getInstance()), StandardCharsets.UTF_8);
        Files.writeString(out.resolve("refusal-event-amount-null.json"),
                set(ref, "/event/amountMinor", NullNode.getInstance()), StandardCharsets.UTF_8);
        Files.writeString(out.resolve("refusal-creditPreBalance-null.json"),
                set(ref, "/ledgerEffect/creditPreBalanceMinor", NullNode.getInstance()), StandardCharsets.UTF_8);
        Files.writeString(out.resolve("refusal-creditPostBalance-null.json"),
                set(ref, "/ledgerEffect/creditPostBalanceMinor", NullNode.getInstance()), StandardCharsets.UTF_8);
        // The acta-verify CLI key-file format (public key only).
        String pem = "-----BEGIN AGENT NOTARY PUBLIC KEY-----\nAlgorithm: ML-DSA-65\n"
                + Base64.getEncoder().encodeToString(PUB) + "\n-----END AGENT NOTARY PUBLIC KEY-----\n";
        Files.writeString(out.resolve("notary-public.pem"), pem, StandardCharsets.US_ASCII);
    }
}
