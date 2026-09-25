package com.agentnotary.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * The AC-18 validator, wired into the build.
 *
 * <p><b>READ THIS BEFORE TRUSTING THIS CLASS. It cannot catch a format bump, and on 2026-09-22 it
 * did not.</b> Every artifact below is a STORED FILE, so the only drift it can detect is a fixture
 * drifting from a schema. When the emitter went {@code agent-notary-acta/v3 -> v4} that evening -
 * three new fields inside the SIGNED facts - nothing here went red, because nobody had touched a
 * fixture. The product had drifted from both, and that was invisible from here.
 *
 * <p><b>What it is for now, correctly scoped.</b> It guards the FROZEN historical corpus (the v3
 * actas a demo run wrote to {@code demo/output} on 2026-09-19, committed since 2026-09-24 as test resources under
 * {@code frozen-v3-corpus-2026-09-19/}, and the two 2026-09-22 branch fixtures) against the FROZEN v3 schema
 * set in {@code schemas/frozen/acta-v3}, which is the pair that is genuinely about stored files: a
 * holder may still present a v3 acta years from now, and the SDK has to be able to read it. Whether
 * the SYSTEM still emits what the schemas describe is decided somewhere else entirely, by
 * {@code EmittedActaSchemaLiveConformanceTest} in notary-app, which boots the application and
 * validates what it emits over real HTTP.
 *
 * <p><b>Both directions are proven here, deliberately.</b> The positive half checks that every
 * artifact the system really emitted conforms. The negative half checks that the validator actually
 * REJECTS: one field of the wrong type, one required field missing, one added field, one bad
 * timestamp, and a format-version bump. A validator only ever shown to pass is decoration; this
 * project treats an inert check as worse than no check.
 */
class EmittedArtifactSchemaConformanceTest {

    /**
     * The mandate registration body {@code demo/run-demo.sh} actually POSTs (its {@code MANDATE_REQUEST}
     * jq literal). Kept here as a literal, and {@link #theDemoScriptStillSendsTheseFieldNames()} fails
     * if the script and this copy ever drift apart.
     */
    private static final String DEMO_MANDATE_REQUEST = """
            {
              "principalId": "acme-corp",
              "agentId": "agent-007",
              "validFrom": "2026-01-01T00:00:00Z",
              "validUntil": "2027-01-01T00:00:00Z",
              "perTransactionMaxMinor": 10000,
              "perDayMaxMinor": 25000,
              "allowedCurrencies": ["USD"],
              "counterpartyAllowList": [],
              "counterpartyDenyList": ["blocked-vendor"],
              "approvalRequiredThresholdMinor": null,
              "openingBalanceMinor": 100000
            }""";

    /** The action body {@code demo/run-demo.sh} actually POSTs (its {@code submit_action} jq literal). */
    private static final String DEMO_ACTION_EVENT_REQUEST = """
            {
              "mandateId": "mandate-1",
              "mandateVersion": 1,
              "actionType": "pay",
              "counterpartyId": "vendor-c",
              "amountMinor": 15000,
              "currency": "USD",
              "railReference": "rail-ref-demo",
              "agentIntentHash": "intent-hash-demo"
            }""";

    private static Path repoRoot() {
        Path here = Path.of(System.getProperty("user.dir")).toAbsolutePath().normalize();
        for (Path p = here; p != null; p = p.getParent()) {
            if (Files.isRegularFile(p.resolve("demo/run-demo.sh")) && Files.isDirectory(p.resolve("schemas/frozen/acta-v3"))) {
                return p;
            }
        }
        throw new IllegalStateException("Could not locate the repo root (no demo/run-demo.sh + schemas/frozen/acta-v3) from "
                + here);
    }

    /**
     * Round 3 of 2026-09-24 (round-2 gate action A3): the frozen v3 corpus is read from COMMITTED test resources,
     * byte-identical copies of the {@code demo/output} files a real demo run emitted on 2026-09-19. It used to be
     * read from {@code demo/output} itself, which is gitignored, so a fresh clone failed this class with 15 errors -
     * and a fresh demo run (which now emits v4) would have overwritten the very corpus this class freezes.
     */
    static final String FROZEN_V3_CORPUS = "/frozen-v3-corpus-2026-09-19/";

    private static JsonNode corpus(String fileName) {
        try (var in = EmittedArtifactSchemaConformanceTest.class.getResourceAsStream(FROZEN_V3_CORPUS + fileName)) {
            if (in == null) {
                throw new IllegalStateException("missing committed corpus file " + FROZEN_V3_CORPUS + fileName);
            }
            return FidezSchemas.mapper().readTree(in);
        } catch (IOException e) {
            throw new UncheckedIOException("Could not read " + FROZEN_V3_CORPUS + fileName, e);
        }
    }

    // ------------------------------------------------------------------ the set itself (C1)

    @Test
    @DisplayName("every schema in the set loads as a JSON Schema 2020-12 document")
    void everySchemaLoads() {
        for (String name : FidezSchemas.ALL) {
            assertNotNull(FidezSchemas.schema(name), name + " did not load");
        }
        assertEquals(12, FidezSchemas.ALL.size(),
                "The schema count changed. That is not a failure by itself - but it has to be a "
                        + "DELIBERATE edit here, not a file that quietly appeared or vanished.");
    }

    @Test
    @DisplayName("the canonical schemas/ directory on disk is exactly the set this code knows about")
    void diskAndCodeAgreeOnTheSet() {
        List<String> onDisk = FidezSchemas.fileNamesOnDisk(repoRoot().resolve("schemas/current"));
        assertEquals(FidezSchemas.ALL.stream().sorted().toList(), onDisk,
                "schemas/v0 on disk and FidezSchemas.ALL disagree. A schema file added without being "
                        + "registered here is never validated against anything.");
    }

    // ------------------------------------------------------- positive half: the real artifacts (C2)

    @ParameterizedTest(name = "{0} conforms to fidez-acta.schema.json")
    @ValueSource(strings = {"acta1.json", "acta2.json", "acta3.json"})
    @DisplayName("every acta the system actually emitted conforms to the schema derived from it")
    void emittedActasConform(String path) {
        assertEquals(List.of(), FidezSchemas.violationsAgainstFrozenV3(FidezSchemas.ACTA, corpus(path)),
                path + " no longer matches fidez-acta.schema.json. Either the emitted format changed "
                        + "and the schema must follow, or the emitter regressed.");
    }

    @Test
    @DisplayName("the mandate the system actually emitted conforms")
    void emittedMandateConforms() {
        assertEquals(List.of(),
                FidezSchemas.violationsAgainstFrozenV3(FidezSchemas.MANDATE, corpus("mandate.json")));
    }

    @Test
    @DisplayName("the two request bodies the demo actually sends conform")
    void demoRequestBodiesConform() {
        assertEquals(List.of(),
                FidezSchemas.violations(FidezSchemas.MANDATE_REQUEST, DEMO_MANDATE_REQUEST));
        assertEquals(List.of(),
                FidezSchemas.violations(FidezSchemas.ACTION_EVENT_REQUEST, DEMO_ACTION_EVENT_REQUEST));
    }

    /**
     * The three actas in {@code demo/output} all emit {@code railConfirmationOrNull = null} and
     * {@code approvalOrNull = null}, so that corpus never exercises either branch and a schema error
     * in them would go undetected forever. These two actas were emitted on 2026-09-22 by a real run of
     * {@link FidezReplayCli} against the notary-app jar, one carrying a rail confirmation (which
     * promoted the acta to evidence grade ATTESTED) and one carrying a single-use human approval.
     * They are ADDED fixtures; nothing in {@code demo/output} was touched.
     */
    @ParameterizedTest(name = "{0} conforms, exercising a branch demo/output never reaches")
    @ValueSource(strings = {"acta-with-rail-confirmation-ATTESTED.json", "acta-with-human-approval.json"})
    @DisplayName("the non-null railConfirmation and approval branches conform")
    void nonNullBranchesConform(String fixture) throws IOException {
        JsonNode acta;
        try (var in = getClass().getResourceAsStream("/emitted-2026-09-22/" + fixture)) {
            assertNotNull(in, "missing fixture " + fixture);
            acta = FidezSchemas.mapper().readTree(in);
        }
        assertEquals(List.of(), FidezSchemas.violationsAgainstFrozenV3(FidezSchemas.ACTA, acta));
        if (fixture.contains("rail-confirmation")) {
            assertFalse(acta.get("railConfirmationOrNull").isNull(),
                    "fixture no longer carries a rail confirmation, so it stops exercising the branch");
            assertEquals("ATTESTED", acta.get("evidenceGrade").asText());
            assertEquals(List.of(), FidezSchemas.violationsAgainstFrozenV3(FidezSchemas.RAIL_CONFIRMATION,
                    acta.get("railConfirmationOrNull")));
        } else {
            assertFalse(acta.get("approvalOrNull").isNull(),
                    "fixture no longer carries an approval, so it stops exercising the branch");
            assertEquals(List.of(), FidezSchemas.violationsAgainstFrozenV3(FidezSchemas.HUMAN_APPROVAL,
                    acta.get("approvalOrNull")));
        }
    }

    @Test
    @DisplayName("the acta sub-objects validate standalone against their own schemas")
    void subObjectsConformStandalone() {
        JsonNode acta = corpus("acta3.json");
        assertEquals(List.of(), FidezSchemas.violationsAgainstFrozenV3(FidezSchemas.MANDATE_SNAPSHOT, acta.get("mandateSnapshot")));
        assertEquals(List.of(), FidezSchemas.violationsAgainstFrozenV3(FidezSchemas.ACTION_EVENT_CORE, acta.get("event")));
        assertEquals(List.of(), FidezSchemas.violationsAgainstFrozenV3(FidezSchemas.LEDGER_EFFECT, acta.get("ledgerEffect")));
        assertEquals(List.of(), FidezSchemas.violationsAgainstFrozenV3(FidezSchemas.LEDGER_ACCOUNT_REF,
                acta.get("ledgerEffect").get("debitAccountRef")));
        for (JsonNode verdict : acta.get("verdicts")) {
            assertEquals(List.of(), FidezSchemas.violationsAgainstFrozenV3(FidezSchemas.VERDICT, verdict),
                    "verdict " + verdict.get("rule").asText() + " does not match fidez-verdict.schema.json");
        }
    }

    @Test
    @DisplayName("the demo script still sends the field names this test claims it sends")
    void theDemoScriptStillSendsTheseFieldNames() {
        String script;
        try {
            script = Files.readString(repoRoot().resolve("demo/run-demo.sh"), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        for (JsonNode body : List.of(FidezSchemas.parse(DEMO_MANDATE_REQUEST),
                FidezSchemas.parse(DEMO_ACTION_EVENT_REQUEST))) {
            body.fieldNames().forEachRemaining(field ->
                    assertTrue(script.contains(field),
                            "demo/run-demo.sh no longer mentions '" + field + "', so the request literal "
                                    + "copied into this test has drifted from the request the system "
                                    + "actually sends."));
        }
    }

    // --------------------------------------------- negative half: the validator must REJECT (C3)

    @Test
    @DisplayName("FIRES: one field of the WRONG TYPE is rejected and the field is named")
    void rejectsAFieldOfTheWrongType() {
        ObjectNode broken = (ObjectNode) corpus("acta3.json").deepCopy();
        broken.put("chainSeq", "3");   // the real acta carries the integer 3
        List<String> violations = FidezSchemas.violationsAgainstFrozenV3(FidezSchemas.ACTA, broken);
        assertFalse(violations.isEmpty(), "a string where an integer belongs was ACCEPTED");
        assertTrue(violations.stream().anyMatch(v -> v.contains("chainSeq")),
                "rejected, but no violation names chainSeq: " + violations);
    }

    @Test
    @DisplayName("FIRES: one REQUIRED field missing is rejected and the field is named")
    void rejectsAMissingRequiredField() {
        ObjectNode broken = (ObjectNode) corpus("acta3.json").deepCopy();
        broken.remove("actaSalt");
        List<String> violations = FidezSchemas.violationsAgainstFrozenV3(FidezSchemas.ACTA, broken);
        assertFalse(violations.isEmpty(), "an acta missing actaSalt was ACCEPTED");
        assertTrue(violations.stream().anyMatch(v -> v.contains("actaSalt")),
                "rejected, but no violation names actaSalt: " + violations);
    }

    @Test
    @DisplayName("FIRES: an UNDECLARED extra field is rejected - this is what catches an added field")
    void rejectsAnUndeclaredField() {
        ObjectNode broken = (ObjectNode) corpus("acta3.json").deepCopy();
        broken.put("settlementFinalityAt", "2026-09-20T00:00:00Z");
        List<String> violations = FidezSchemas.violationsAgainstFrozenV3(FidezSchemas.ACTA, broken);
        assertFalse(violations.isEmpty(), "an acta with an extra field was ACCEPTED");
        assertTrue(violations.stream().anyMatch(v -> v.contains("settlementFinalityAt")),
                "rejected, but no violation names the extra field: " + violations);
    }

    @Test
    @DisplayName("FIRES: a format-version BUMP is rejected - the drift detector this whole slice exists for")
    void rejectsAFormatVersionBump() {
        ObjectNode broken = (ObjectNode) corpus("acta3.json").deepCopy();
        broken.put("actaFormatVersion", "agent-notary-acta/v5");
        List<String> violations = FidezSchemas.violationsAgainstFrozenV3(FidezSchemas.ACTA, broken);
        assertFalse(violations.isEmpty(),
                "a v5 acta validated against the frozen v3 schema. The drift detector is INERT.");
        assertTrue(violations.stream().anyMatch(v -> v.contains("actaFormatVersion")),
                "rejected, but no violation names actaFormatVersion: " + violations);
    }

    @Test
    @DisplayName("FIRES: a malformed timestamp is rejected - proves format assertions are ON, not annotations")
    void rejectsAMalformedTimestamp() {
        ObjectNode broken = (ObjectNode) corpus("acta3.json").deepCopy();
        broken.put("notaryTimestamp", "the nineteenth of September");
        List<String> violations = FidezSchemas.violationsAgainstFrozenV3(FidezSchemas.ACTA, broken);
        assertFalse(violations.isEmpty(),
                "a non-date validated as a date-time. Format assertions are OFF and every "
                        + "\"format\": \"date-time\" in the set is decoration.");
        assertTrue(violations.stream().anyMatch(v -> v.contains("notaryTimestamp")),
                "rejected, but no violation names notaryTimestamp: " + violations);
    }

    @Test
    @DisplayName("FIRES: a verdict code that is not a value-free token is rejected")
    void rejectsAFreeTextVerdictCode() {
        ObjectNode verdict = (ObjectNode) corpus("acta3.json").get("verdicts").get(2).deepCopy();
        assertEquals("PER_TRANSACTION_MAX_EXCEEDED", verdict.get("code").asText(),
                "fixture drift: acta3 verdict #3 is no longer the per-transaction violation");
        verdict.put("code", "amount 15000 > limit 10000");
        assertFalse(FidezSchemas.violationsAgainstFrozenV3(FidezSchemas.VERDICT, verdict).isEmpty(),
                "free text was accepted where a value-free code belongs");
    }

    @Test
    @DisplayName("FIRES: a MISSPELT clientActionRef in a request is rejected before it is ever sent")
    void rejectsAMisspeltIdempotencyKey() {
        ObjectNode request = (ObjectNode) FidezSchemas.parse(DEMO_ACTION_EVENT_REQUEST).deepCopy();
        request.put("clientActionReference", "order-4471");   // the real field is clientActionRef
        List<String> violations = FidezSchemas.violations(FidezSchemas.ACTION_EVENT_REQUEST, request);
        assertFalse(violations.isEmpty(),
                "a misspelt idempotency key was accepted. Jackson drops it server-side, so a retried "
                        + "POST after a timeout would produce a SECOND acta and a SECOND debit.");
        assertTrue(violations.stream().anyMatch(v -> v.contains("clientActionReference")), violations.toString());
    }


    @Test
    @DisplayName("the frozen acta-v3 set on disk carries the same twelve documents")
    void theFrozenV3SetIsComplete() {
        assertEquals(FidezSchemas.ALL.stream().sorted().toList(),
                FidezSchemas.fileNamesOnDisk(repoRoot().resolve("schemas/frozen/acta-v3")),
                "the frozen v3 set is not the same set of documents as the live one, so some stored "
                        + "historical artifact has nothing to be validated against");
    }

    @Test
    @DisplayName("the CURRENT set REFUSES the stored v3 corpus, and that is the right answer")
    void theCurrentSetRefusesTheStoredV3Corpus() {
        List<String> violations = FidezSchemas.violations(FidezSchemas.ACTA, corpus("acta3.json"));
        assertFalse(violations.isEmpty(),
                "demo/output/acta3.json is a v3 acta and the current schema set describes v4. If the "
                        + "current set ACCEPTS it, the const and the added signed fields are not being "
                        + "enforced, and the whole set has gone back to validating everything.");
        assertTrue(violations.stream().anyMatch(v -> v.contains("actaFormatVersion")), violations.toString());
    }

    // ------------------------------------------------- the negative half is not vacuous (C3 guard)

    static List<String> everySchemaName() {
        return FidezSchemas.ALL;
    }

    @ParameterizedTest(name = "{0} rejects at least one document")
    @MethodSource("everySchemaName")
    @DisplayName("no schema in the set is a rubber stamp: each rejects a plainly wrong document")
    void noSchemaAcceptsEverything(String schemaName) {
        assertFalse(FidezSchemas.violations(schemaName, "\"not an object at all\"").isEmpty(),
                schemaName + " accepted a bare string. It constrains nothing and is decoration.");
        assertFalse(FidezSchemas.violations(schemaName, "{\"qqqUnknownFieldQqq\": 1}").isEmpty(),
                schemaName + " accepted an object of entirely unknown fields.");
    }
}
