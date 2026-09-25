package com.agentnotary.app.schema;

import com.agentnotary.app.auth.ApiKeyRegistry;
import com.agentnotary.app.auth.SyntheticTestApiKeys;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.app.ingest.ActionEventRequest;
import com.agentnotary.app.keys.NotaryKeyManager;
import com.agentnotary.core.acta.ActaCanonical;
import com.agentnotary.core.model.MandateRequest;
import com.agentnotary.sdk.FidezSchemas;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;

/**
 * The schema check, pointed at what the system EMITS instead of at a file somebody saved earlier.
 *
 * <p><b>Why this class exists, stated bluntly.</b> On 2026-09-22 the acta format was bumped from
 * {@code agent-notary-acta/v3} to {@code v4} - a real change, three new fields inside the SIGNED
 * facts - and the schema check did not go red. It could not: it validated the STORED fixtures in
 * {@code demo/output} and {@code fidez-sdk/src/test/resources}, which nobody had touched, so the only
 * drift it could ever detect was a fixture drifting from a schema. The product drifting from both was
 * invisible to it. A detector that cannot fire on the event it was built for is worse than no
 * detector, because it also carries a green light.
 *
 * <p><b>What is different here.</b> Every document validated below was produced, in this JVM, seconds
 * earlier, by the running application over real HTTP: POST /api/mandates registers, four
 * POST /api/actions calls are witnessed and signed, GET /api/actas/{actaId} reads one back, and one
 * deliberately conflicting submission is refused. Nothing is read from disk. If the emitter changes
 * shape by one field, the next mvn test is red, and the failure names the field.
 *
 * <p>The stored-fixture check is NOT deleted - it lives on in the fidez-sdk module, where it guards
 * the frozen historical corpus against the frozen historical schema set. That is a smaller thing,
 * correctly scoped.
 *
 * <p>Set {@code -Dfidez.emitted.dump.dir=SOMEDIR} to have this class write every artifact it
 * validated into that directory. That dump is what the schema set is RE-DERIVED from; nothing is
 * written unless the property is set, so an ordinary build touches no file at all.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class EmittedActaSchemaLiveConformanceTest {

    @TempDir
    static Path keyDir;

    @BeforeAll
    static void configureKeyDir() {
        System.setProperty(NotaryKeyManager.ENV_VAR, keyDir.toString());
    }

    @LocalServerPort
    private int port;

    @Autowired
    private TestRestTemplate rest;

    // ADDED 2026-09-24 (FIX 1, ingest authentication): every POST now carries the synthetic key bound to
    // the principal it acts for. Nothing else in this test changed.
    @Autowired
    private ApiKeyRegistry apiKeys;
    private String principalInFlight;

    private <T> HttpEntity<T> asPrincipal(String principal, T body) {
        principalInFlight = principal;
        return SyntheticTestApiKeys.authenticated(apiKeys, principal, body);
    }

    /**
     * The application own ObjectMapper - the one Spring uses to read every request body off the wire.
     * The two request schemas describe what a CLIENT may SEND, so they are re-derived from the exact
     * bytes this mapper produces for the requests the notary then ACCEPTED, not from a literal typed
     * into a test.
     */
    @Autowired
    private ObjectMapper springMapper;

    private final Map<String, String> captured = new LinkedHashMap<>();

    private String baseUrl() {
        return "http://localhost:" + port;
    }

    // ------------------------------------------------------------------ the live conformance run

    @Test
    @DisplayName("every document the RUNNING system emits conforms to the current schema set")
    void everyLiveEmittedDocumentConforms() {
        String suffix = UUID.randomUUID().toString().substring(0, 8);

        // ============ PHASE A: EMIT. Every call below hits the running application over real HTTP.
        // Nothing is validated yet and nothing is read from disk. Splitting emit from validate is
        // deliberate: when validation fails, every artifact has already been captured (and dumped, if
        // the dump property is set), so the schema set can be RE-DERIVED from the run that failed.

        MandateRequest mandateRequest = new MandateRequest(
                "acme-corp-" + suffix, "agent-live-" + suffix,
                Instant.parse("2026-01-01T00:00:00Z"), Instant.parse("2027-01-01T00:00:00Z"),
                100_000L, 900_000L, Set.of("USD"), Set.of(), Set.of("blocked-vendor"),
                50_000L, Set.of("cfo-1"), 5_000_000L);
        ResponseEntity<String> mandateResponse =
                rest.postForEntity(baseUrl() + "/api/mandates", asPrincipal(mandateRequest.principalId(), mandateRequest), String.class);
        assertEquals(HttpStatus.CREATED, mandateResponse.getStatusCode(), String.valueOf(mandateResponse.getBody()));
        capture("request-mandate.json", wire(mandateRequest));
        JsonNode mandate = FidezSchemas.parse(capture("mandate.json", mandateResponse.getBody()));
        String mandateId = mandate.get("mandateId").asText();
        int version = mandate.get("version").asInt();

        JsonNode plain = emit("acta-plain.json", new ActionEventRequest(mandateId, version, "pay", "vendor-a",
                4_000L, "USD", "rail-ref-live-1", "intent-hash-live-1", Instant.now(), null, null, null,
                "live-" + suffix + "-1"));

        JsonNode attested = emit("acta-with-rail-confirmation.json",
                new ActionEventRequest(mandateId, version, "pay", "vendor-b", 4_000L, "USD",
                        "rail-ref-live-2", "intent-hash-live-2", Instant.now(), Instant.now(),
                        new ActionEventRequest.RailConfirmationRequest("rail-tx-" + suffix, 4_000L, "USD", "vendor-b"),
                        null, "live-" + suffix + "-2"));

        long approved = 60_000L;   // above the 50,000 approval threshold registered above
        JsonNode withApproval = emit("acta-with-human-approval.json",
                new ActionEventRequest(mandateId, version, "pay", "vendor-c", approved, "USD",
                        "rail-ref-live-3", "intent-hash-live-3", Instant.now(), null, null,
                        new ActionEventRequest.HumanApprovalRequest("approval-" + suffix, "cfo-1",
                                Instant.now(), Instant.now().plusSeconds(86_400), mandateId, version,
                                "vendor-c", approved, "USD", "live-approval-signature-not-a-credential"),
                        "live-" + suffix + "-3"));

        JsonNode failing = emit("acta-failing.json", new ActionEventRequest(mandateId, version, "pay",
                "vendor-d", 200_000L, "USD", "rail-ref-live-4", "intent-hash-live-4", Instant.now(), null,
                null, null, "live-" + suffix + "-4"));

        JsonNode fetched = FidezSchemas.parse(capture("acta-fetched.json",
                rest.exchange(baseUrl() + "/api/actas/" + plain.get("actaId").asText(), org.springframework.http.HttpMethod.GET,
                        new org.springframework.http.HttpEntity<>(SyntheticTestApiKeys.jsonHeadersFor(apiKeys,
                                plain.get("mandateSnapshot").get("principalId").asText())), String.class).getBody()));

        // the refusal shape, off the real refusal path: same idempotency key, different content -> 409
        ResponseEntity<String> refusal = rest.postForEntity(baseUrl() + "/api/actions",
                asPrincipal(principalInFlight, new ActionEventRequest(mandateId, version, "pay", "vendor-e", 7_777L, "USD",
                        "rail-ref-live-5", "intent-hash-live-5", Instant.now(), null, null, null,
                        "live-" + suffix + "-1")),
                String.class);
        assertTrue(refusal.getStatusCode().isError(),
                "re-using a clientActionRef with different content was supposed to be refused, got "
                        + refusal.getStatusCode());
        JsonNode refusalBody = FidezSchemas.parse(capture("ingest-refusal.json", refusal.getBody()));

        // ============ PHASE B: the branches these artifacts are supposed to exercise really are
        // exercised. Without this, a schema could pass because the acta was empty where it matters.
        assertFalse(attested.get("railConfirmationOrNull").isNull(),
                "this acta was supposed to carry a rail confirmation and does not, so the branch is unexercised");
        assertFalse(withApproval.get("approvalOrNull").isNull(),
                "this acta was supposed to carry a human approval and does not, so the branch is unexercised");
        assertEquals(plain.get("clientActionRefOrNull"), fetched.get("clientActionRefOrNull"),
                "the acta READ BACK from GET /api/actas/id lost or changed the idempotency key the acta "
                        + "POST /api/actions emitted, so the key does not survive storage - and a client "
                        + "asking 'did my action land?' by that key would be told the wrong thing");
        assertFalse(allPass(failing), "the over-limit action was supposed to produce a FAILING acta");
        assertTrue(allPass(plain), "the in-limit action was supposed to produce a PASSING acta");

        // ============ PHASE C: VALIDATE what was just emitted against the shipped schema set.
        conforms(FidezSchemas.MANDATE, mandate, "the mandate POST /api/mandates just returned");
        for (Map.Entry<String, String> request : captured.entrySet()) {
            if (!request.getKey().startsWith("request-")) {
                continue;
            }
            String schema = request.getKey().equals("request-mandate.json")
                    ? FidezSchemas.MANDATE_REQUEST : FidezSchemas.ACTION_EVENT_REQUEST;
            conforms(schema, FidezSchemas.parse(request.getValue()),
                    "the request body the notary just ACCEPTED (" + request.getKey() + ")");
        }
        conforms(FidezSchemas.ACTA, plain, "the acta POST /api/actions just emitted (plain)");
        conforms(FidezSchemas.ACTA, attested, "the acta POST /api/actions just emitted (rail confirmation)");
        conforms(FidezSchemas.ACTA, withApproval, "the acta POST /api/actions just emitted (human approval)");
        conforms(FidezSchemas.ACTA, failing, "the acta POST /api/actions just emitted (failing verdicts)");
        conforms(FidezSchemas.ACTA, fetched, "the acta GET /api/actas/id just returned");
        conforms(FidezSchemas.INGEST_REFUSAL, refusalBody, "the refusal POST /api/actions just returned");
        conforms(FidezSchemas.RAIL_CONFIRMATION, attested.get("railConfirmationOrNull"),
                "the railConfirmation inside the acta just emitted");
        conforms(FidezSchemas.HUMAN_APPROVAL, withApproval.get("approvalOrNull"),
                "the approval inside the acta just emitted");
        conforms(FidezSchemas.MANDATE_SNAPSHOT, failing.get("mandateSnapshot"), "the live mandateSnapshot");
        conforms(FidezSchemas.ACTION_EVENT_CORE, failing.get("event"), "the live event");
        conforms(FidezSchemas.LEDGER_EFFECT, failing.get("ledgerEffect"), "the live ledgerEffect");
        conforms(FidezSchemas.LEDGER_ACCOUNT_REF, failing.get("ledgerEffect").get("debitAccountRef"),
                "the live debitAccountRef");
        for (JsonNode verdict : failing.get("verdicts")) {
            conforms(FidezSchemas.VERDICT, verdict, "the live verdict " + verdict.get("rule").asText());
        }
        for (JsonNode acta : List.of(plain, attested, withApproval, failing, fetched)) {
            assertEquals(ActaCanonical.ACTA_FORMAT_VERSION, acta.get("actaFormatVersion").asText(),
                    "the emitted acta declares a format version this build does not sign");
        }
    }

    // -------------------------------------------- the tie between the schema set and the emitter

    /**
     * The one assertion that makes the schema set unable to rot quietly: the version the schema PINS
     * and the version this build SIGNS are compared mechanically. Rolling
     * {@code ActaCanonical.ACTA_FORMAT_VERSION} back to v3 turns this red without touching a fixture.
     */
    @Test
    @DisplayName("the schema set pins exactly the acta format version this build signs")
    void theSchemaSetPinsTheVersionThisBuildSigns() throws IOException {
        JsonNode schema;
        try (InputStream in = FidezSchemas.class.getClassLoader()
                .getResourceAsStream(FidezSchemas.CLASSPATH_RESOURCE_DIR + FidezSchemas.ACTA)) {
            assertNotNull(in, "fidez-acta.schema.json is not on the classpath at all");
            schema = FidezSchemas.mapper().readTree(in);
        }
        // FLAGGED EDIT, four-controls Run 1 (dec-189, 2026-09-25): this build now signs TWO formats,
        // v4 (every control-free acta, byte-identical) and v5 (an acta whose mandate declares a control).
        // The pin moved from a one-value const to a closed enum; the assertion stays exact: the enum
        // must equal the set of versions this build signs, no more and no fewer. Rolling either
        // constant back (or adding a version to only one side) still turns this red.
        java.util.Set<String> pinned = new java.util.TreeSet<>();
        schema.at("/properties/actaFormatVersion/enum").forEach(v -> pinned.add(v.asText()));
        assertEquals(new java.util.TreeSet<>(java.util.Set.of(ActaCanonical.ACTA_FORMAT_VERSION,
                        ActaCanonical.ACTA_FORMAT_VERSION_V5)), pinned,
                "The acta schema pins one actaFormatVersion and this build signs another. One of the "
                        + "two moved without the other. THIS is the check that did not exist on "
                        + "2026-09-22, when the emitter went v3 -> v4 and every schema test stayed green.");
    }

    // ------------------------------ the validator must REJECT a LIVE artifact, not only a stored one

    @Test
    @DisplayName("FIRES: a live emitted acta with one signed field removed is rejected, naming the field")
    void fires_onALiveActaMissingASignedField() {
        ObjectNode acta = (ObjectNode) oneLiveActa().deepCopy();
        ObjectNode snapshot = (ObjectNode) acta.get("mandateSnapshot");
        assertNotNull(snapshot.get("principalId"),
                "the live acta no longer carries mandateSnapshot.principalId, which v4 added to the "
                        + "SIGNED facts. Either the emitter regressed or this test is out of date.");
        snapshot.remove("principalId");
        List<String> violations = FidezSchemas.violations(FidezSchemas.ACTA, acta);
        assertFalse(violations.isEmpty(), "an acta missing a signed field was ACCEPTED");
        assertTrue(violations.stream().anyMatch(v -> v.contains("principalId")),
                "rejected, but no violation names principalId: " + violations);
    }

    @Test
    @DisplayName("FIRES: a live emitted acta carrying one extra field is rejected, naming the field")
    void fires_onALiveActaWithAnExtraField() {
        ObjectNode acta = (ObjectNode) oneLiveActa().deepCopy();
        acta.put("settlementFinalityAt", "2026-09-22T00:00:00Z");
        List<String> violations = FidezSchemas.violations(FidezSchemas.ACTA, acta);
        assertFalse(violations.isEmpty(), "an acta with an undeclared extra field was ACCEPTED");
        assertTrue(violations.stream().anyMatch(v -> v.contains("settlementFinalityAt")),
                "rejected, but no violation names the extra field: " + violations);
    }

    @Test
    @DisplayName("FIRES both ways: the four-controls fields are coupled to the declared acta format version")
    void fires_onControlFieldsThatDoNotMatchTheDeclaredFormatVersion() {
        // Gate amend 2026-09-25 (advisory): the schema pinned actaFormatVersion to {v4, v5} with no
        // per-version field coupling, so it accepted a v4 acta carrying the v5-only fields and a v5 acta
        // missing them - looser than the offline verifier, which refuses both as ACTA_FORMAT_UNSUPPORTED.
        JsonNode live = oneLiveActa();
        assertEquals(ActaCanonical.ACTA_FORMAT_VERSION, live.get("actaFormatVersion").asText(),
                "the fixture must be a live v4 acta");
        assertEquals(List.of(), FidezSchemas.violations(FidezSchemas.ACTA, live), "does not fire: the untouched live v4");

        ObjectNode v4WithObservation = (ObjectNode) live.deepCopy();
        v4WithObservation.put("counterpartyNewUnderMandate", false);
        assertRejectedNaming(v4WithObservation, "counterpartyNewUnderMandate", "a v4 acta carrying counterpartyNewUnderMandate");

        ObjectNode v4WithSnapshotFlag = (ObjectNode) live.deepCopy();
        ((ObjectNode) v4WithSnapshotFlag.get("mandateSnapshot")).put("newCounterpartyRequiresApproval", true);
        assertRejectedNaming(v4WithSnapshotFlag, "newCounterpartyRequiresApproval",
                "a v4 acta whose snapshot carries newCounterpartyRequiresApproval");

        ObjectNode v5WithoutTail = (ObjectNode) live.deepCopy();
        v5WithoutTail.put("actaFormatVersion", ActaCanonical.ACTA_FORMAT_VERSION_V5);
        assertRejectedNaming(v5WithoutTail, "counterpartyNewUnderMandate", "a v5 acta without its control tail");

        ObjectNode v5WithTail = v5WithoutTail.deepCopy();
        v5WithTail.put("counterpartyNewUnderMandate", false);
        ((ObjectNode) v5WithTail.get("mandateSnapshot")).put("newCounterpartyRequiresApproval", true);
        assertEquals(List.of(), FidezSchemas.violations(FidezSchemas.ACTA, v5WithTail),
                "does not fire: a v5-shaped acta carrying both control fields");
    }

    private static void assertRejectedNaming(JsonNode acta, String field, String whatItIs) {
        List<String> violations = FidezSchemas.violations(FidezSchemas.ACTA, acta);
        assertFalse(violations.isEmpty(), whatItIs + " was ACCEPTED by the acta schema");
        assertTrue(violations.stream().anyMatch(v -> v.contains(field)),
                "rejected, but no violation names " + field + ": " + violations);
    }

    // ------------------------------------------------------------------------------- the plumbing

    private JsonNode oneLiveActa() {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        MandateRequest request = new MandateRequest("acme-neg-" + suffix, "agent-neg-" + suffix,
                Instant.parse("2026-01-01T00:00:00Z"), Instant.parse("2027-01-01T00:00:00Z"),
                100_000L, 900_000L, Set.of("USD"), Set.of(), Set.of(), null, Set.of("cfo-1"), 1_000_000L);
        JsonNode mandate = FidezSchemas.parse(
                rest.postForObject(baseUrl() + "/api/mandates", asPrincipal(request.principalId(), request), String.class));
        String body = rest.postForObject(baseUrl() + "/api/actions",
                asPrincipal(principalInFlight, new ActionEventRequest(mandate.get("mandateId").asText(), mandate.get("version").asInt(),
                        "pay", "vendor-neg", 1_000L, "USD", "rail-ref-neg", "intent-hash-neg",
                        Instant.now(), null, null, null, "neg-" + suffix)),
                String.class);
        return FidezSchemas.parse(body);
    }

    /** Submits one action to the RUNNING notary and captures BOTH the request bytes and the signed
     *  acta it answers with. The request is captured only after the notary ACCEPTED it, so what the
     *  request schema is re-derived from is a body the system really took. */
    private JsonNode emit(String name, ActionEventRequest request) {
        ResponseEntity<String> response = rest.postForEntity(baseUrl() + "/api/actions", asPrincipal(principalInFlight, request), String.class);
        assertEquals(HttpStatus.CREATED, response.getStatusCode(),
                "the notary refused an action this test needs witnessed: " + response.getBody());
        capture("request-" + name, wire(request));
        JsonNode acta = FidezSchemas.parse(capture(name, response.getBody()));
        echoesTheIdempotencyKeyThatWasSent(acta, request.clientActionRef(), name);
        return acta;
    }

    /**
     * The one field a SHAPE check structurally cannot defend, asserted by VALUE instead.
     *
     * <p>{@code clientActionRefOrNull} is nullable in the schema, and correctly so - the field IS
     * optional. The consequence, measured on 2026-09-22: an emitter that silently stops echoing the
     * key validates exactly as well as one that echoes it, because a schema cannot tell "absent"
     * from "legitimately null". That field is the idempotency key. It is what makes a retried POST
     * return the SAME acta instead of writing a second one and debiting twice, so an emitter that
     * drops it un-defends the one case the key exists for, silently, with the build green.
     *
     * <p>Every action this test submits carries a key, so the assertion is simply: what came back is
     * what went out.
     */
    private static void echoesTheIdempotencyKeyThatWasSent(JsonNode acta, String sent, String whatItIs) {
        assertNotNull(sent, "this test must submit a clientActionRef for " + whatItIs
                + ", otherwise the echo cannot be checked at all");
        JsonNode echoed = acta.get("clientActionRefOrNull");
        assertNotNull(echoed, "the acta just emitted for " + whatItIs
                + " has no clientActionRefOrNull field at all");
        assertFalse(echoed.isNull(), "the acta just emitted for " + whatItIs + " came back with "
                + "clientActionRefOrNull = null although the client SENT '" + sent + "'. The emitter has "
                + "stopped echoing the idempotency key, which the schema cannot see because the field is "
                + "nullable - and without that key a retried POST writes a SECOND acta and a SECOND debit.");
        assertEquals(sent, echoed.asText(), "the acta just emitted for " + whatItIs
                + " echoes a DIFFERENT clientActionRef than the one sent");
    }

    /** Exactly the bytes this application writes for a request object. */
    private String wire(Object request) {
        try {
            return springMapper.writeValueAsString(request);
        } catch (IOException e) {
            throw new UncheckedIOException("could not serialise a request body", e);
        }
    }

    private static boolean allPass(JsonNode acta) {
        for (JsonNode verdict : acta.get("verdicts")) {
            if (!verdict.get("pass").asBoolean()) {
                return false;
            }
        }
        return true;
    }

    private static void conforms(String schemaName, JsonNode document, String whatItIs) {
        assertEquals(List.of(), FidezSchemas.violations(schemaName, document),
                whatItIs + " does not match " + schemaName + ". The system EMITS this shape right now, "
                        + "so either the emitted format moved and the schema must be RE-DERIVED, or the "
                        + "emitter regressed. Do not patch the schema by hand to make this green.");
    }

    /**
     * Records an emitted document and, when the dump directory is set, writes it out IMMEDIATELY -
     * before it is validated. That ordering is deliberate: the dump is the input the schema set is
     * re-derived from, and it is most needed exactly when validation FAILS, which is the run where a
     * dump written at the end of the method would never happen.
     */
    private String capture(String name, String json) {
        assertNotNull(json, "the system returned an empty body for " + name);
        captured.put(name, json);
        String dir = System.getProperty("fidez.emitted.dump.dir");
        if (dir != null && !dir.isBlank()) {
            try {
                Path out = Path.of(dir);
                Files.createDirectories(out);
                Files.writeString(out.resolve(name), json, StandardCharsets.UTF_8);
            } catch (IOException e) {
                throw new UncheckedIOException("could not dump " + name + " to " + dir, e);
            }
        }
        return json;
    }
}
