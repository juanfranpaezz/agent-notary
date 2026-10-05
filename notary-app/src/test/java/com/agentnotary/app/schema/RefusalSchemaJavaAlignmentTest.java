package com.agentnotary.app.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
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
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.security.KeyPair;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * Verifier AMEND 80 (2026-10-05): the acta schema and the Java format gate must agree on refusal facts, the stricter
 * rule winning. F-A: a {@code refusal} object is allowed ONLY on an agent-notary-acta/v5 acta whose event is a refusal
 * (actionType "refusal", amountMinor 0); before the fix the schema accepted it on a four-controls payment that Java
 * refuses. F-B: a refusal needs a non-empty code, attemptedAsset and ledgerEventRef; before the fix Java accepted
 * what the schema rejects. Every case asserts BOTH sides; the narrow control-free exemption is guarded on every path.
 */
class RefusalSchemaJavaAlignmentTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final KeyPair KEYS = BcMlDsaSigner.generateKeyPair();
    private static final byte[] PUBLIC_KEY = KEYS.getPublic().getEncoded();
    private static final Instant NOW = Instant.parse("2026-10-05T15:00:00Z");
    private static final Instant OCCURRED = Instant.parse("2026-10-05T14:59:30Z");
    private static final Instant FROM = Instant.parse("2026-10-01T00:00:00Z");
    private static final Instant UNTIL = Instant.parse("2026-12-31T00:00:00Z");
    private static final RefusalFacts REFUSAL = new RefusalFacts("PER_TRANSACTION_MAX_EXCEEDED", 1_200_000L, "USD",
            "ledger-event-42");

    private static MandateSnapshot controlFree() {
        return new MandateSnapshot("mandate-refusal", 1, "principal-r", 1_000_000L, 1_500_000L, Set.of("USD"),
                Set.of(), Set.of(), null, Set.of(), FROM, UNTIL);
    }

    private static MandateSnapshot allControls() {
        return new MandateSnapshot("mandate-refusal-k5", 1, "principal-r", 1_000_000L, 5_000_000L, Set.of("USD"),
                Set.of(), Set.of(), null, Set.of(), FROM, UNTIL, Boolean.TRUE, 86_400L, 3_000_000L, 10, 8_000_000L,
                "America/Argentina/Buenos_Aires", 2_000_000L, "CALENDAR_MONTH", null);
    }

    private static ObjectNode json(ActaRecord acta) throws Exception {
        return (ObjectNode) MAPPER.readTree(ActaJson.toJson(acta));
    }

    /** A genuine v5 four-controls PAYMENT (no refusal facts), built through ActaBuilder. */
    private static ObjectNode fourControlsPayment() throws Exception {
        ActionEventCore event = new ActionEventCore("payment", "seller-a", 100_000L, "USD", "rail-ref-p",
                "intent-p", OCCURRED);
        LedgerEffect effect = new LedgerEffect(LedgerAccountRef.principal("principal-r", "USD"),
                LedgerAccountRef.counterparty("seller-a", "USD"), 5_000_000L, 4_900_000L, 0L, 100_000L);
        return json(ActaBuilder.build("acta-0a0a0a0a-0000-4000-8000-0000000000a5", NOW, null, allControls(), event,
                null, null, 100_000L, effect, 86_400L, ActaCanonical.GENESIS_HASH, 1L, new BcMlDsaSigner(KEYS), true,
                true, "a5".repeat(32), ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, "proposal:p3:payment:1",
                Boolean.FALSE, 100_000L, 1, 100_000L, 100_000L, null));
    }

    /** The two refusal goldens (same shape as RefusalActaSchemaTest), built through ActaBuilder. */
    private static ObjectNode refusalGolden(String which) throws Exception {
        ActionEventCore event = new ActionEventCore(RefusalFacts.ACTION_TYPE, "seller-a", 0L, "USD", "rail-ref-r",
                "intent-r", OCCURRED);
        LedgerEffect noMovement = new LedgerEffect(LedgerAccountRef.principal("principal-r", "USD"),
                LedgerAccountRef.counterparty("seller-a", "USD"), 5_000_000L, 5_000_000L, 0L, 0L);
        if ("control-free".equals(which)) {
            return json(ActaBuilder.build("acta-0c0c0c0c-0000-4000-8000-0000000000cf", NOW, null, controlFree(), event,
                    null, null, 0L, noMovement, 86_400L, ActaCanonical.GENESIS_HASH, 1L, new BcMlDsaSigner(KEYS),
                    true, true, "c3".repeat(32), ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED,
                    "proposal:p1:refusal:1", null, null, null, null, null, REFUSAL));
        }
        return json(ActaBuilder.build("acta-0d0d0d0d-0000-4000-8000-0000000000d5", NOW, null, allControls(), event,
                null, null, 1_200_000L, noMovement, 86_400L, ActaCanonical.GENESIS_HASH, 1L, new BcMlDsaSigner(KEYS),
                true, true, "d4".repeat(32), ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, "proposal:p2:refusal:1",
                Boolean.FALSE, 2_500_000L, 3, 4_000_000L, 2_600_000L, REFUSAL));
    }

    /** What Java says about a document on the parse + format-gate path (the path the CLI, ActaOfflineVerifier and
     *  ChainAuditor take): the refusal reason, or null when Java would go on to verify it. */
    private static String javaRejectionOrNull(JsonNode document) {
        try {
            return ActaCanonical.formatRejectionReasonOrNull(ActaJson.fromJson(document.toString()));
        } catch (IllegalArgumentException parseRefusal) {
            return "PARSE: " + parseRefusal.getMessage();
        }
    }

    private static List<String> schemaViolations(JsonNode document) {
        return FidezSchemas.violations(FidezSchemas.ACTA, document);
    }

    @Test
    void doesNotFire_genuinePaymentAndGenuineRefusalsPassBothSides() throws Exception {
        ObjectNode payment = fourControlsPayment();
        assertEquals(List.of(), schemaViolations(payment), "schema: genuine four-controls payment");
        assertNull(javaRejectionOrNull(payment), "java: genuine four-controls payment");
        ActaOfflineVerifier.Outcome outcome = ActaOfflineVerifier.verify(ActaJson.fromJson(payment.toString()),
                PUBLIC_KEY);
        assertTrue(outcome.hashIntegrityOk(), "genuine payment hash integrity: " + outcome);
        for (String which : List.of("control-free", "all-controls")) {
            ObjectNode refusal = refusalGolden(which);
            assertEquals(List.of(), schemaViolations(refusal), "schema: genuine " + which + " refusal");
            assertNull(javaRejectionOrNull(refusal), "java: genuine " + which + " refusal");
        }
    }

    /** F-A: a refusal object on anything that is not a refusal event. */
    static Stream<Arguments> refusalObjectOnANonRefusalEvent() throws Exception {
        ObjectNode paymentWithRefusal = fourControlsPayment();
        paymentWithRefusal.set("refusal", refusalGolden("all-controls").get("refusal").deepCopy());

        ObjectNode k5ActionTypePayment = refusalGolden("all-controls");
        ((ObjectNode) k5ActionTypePayment.get("event")).put("actionType", "payment");

        ObjectNode k5AmountNonZero = refusalGolden("all-controls");
        ((ObjectNode) k5AmountNonZero.get("event")).put("amountMinor", 5L);

        return Stream.of(Arguments.of("four-controls payment + injected refusal", paymentWithRefusal),
                Arguments.of("all-controls refusal golden with actionType payment", k5ActionTypePayment),
                Arguments.of("all-controls refusal golden with amountMinor 5", k5AmountNonZero));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("refusalObjectOnANonRefusalEvent")
    void fA_refusalObjectOnANonRefusalEventIsRejectedBySchemaAndJava(String label, ObjectNode document) {
        List<String> violations = schemaViolations(document);
        assertFalse(violations.isEmpty(), "fires (schema): " + label + " must be schema-rejected");
        assertNotNull(javaRejectionOrNull(document), "fires (java): " + label + " must be refused by Java");
    }

    /** F-B: a refusal without a code, an asset or a ledgerEventRef (JSON null or empty string), both mandates. */
    static Stream<Arguments> malformedRefusalFacts() {
        return Stream.of("control-free", "all-controls").flatMap(which -> Stream.of(
                Arguments.of(which, "code", null), Arguments.of(which, "code", ""),
                Arguments.of(which, "attemptedAsset", null), Arguments.of(which, "attemptedAsset", ""),
                Arguments.of(which, "ledgerEventRef", null), Arguments.of(which, "ledgerEventRef", "")));
    }

    @ParameterizedTest(name = "{0} {1}={2}")
    @MethodSource("malformedRefusalFacts")
    void fB_refusalWithoutCodeAssetOrLedgerRefIsRejectedBySchemaAndJava(String which, String field, String value)
            throws Exception {
        ObjectNode document = refusalGolden(which);
        ObjectNode facts = (ObjectNode) document.get("refusal");
        if (value == null) {
            facts.putNull(field);
        } else {
            facts.put(field, value);
        }
        assertFalse(schemaViolations(document).isEmpty(), "fires (schema): " + which + " " + field + "=" + value);
        assertNotNull(javaRejectionOrNull(document), "fires (java): " + which + " " + field + "=" + value);
    }

    /** The narrow exemption: a control-free v5 acta that is NOT a refusal stays rejected on every path. */
    @Test
    void controlFreeV5NonRefusalStaysRejectedOnEveryPath() throws Exception {
        ObjectNode payment = refusalGolden("control-free");
        payment.remove("refusal");
        ((ObjectNode) payment.get("event")).put("actionType", "payment");
        ObjectNode bare = refusalGolden("control-free");
        bare.remove("refusal");
        for (ObjectNode document : List.of(payment, bare)) {
            assertFalse(schemaViolations(document).isEmpty(), "schema must reject " + document.get("event"));
            assertNotNull(javaRejectionOrNull(document), "java gate must reject " + document.get("event"));
            assertFalse(ActaOfflineVerifier.verify(ActaJson.fromJson(document.toString()), PUBLIC_KEY).overallPass(),
                    "offline verify must FAIL " + document.get("event"));
        }
    }
}
