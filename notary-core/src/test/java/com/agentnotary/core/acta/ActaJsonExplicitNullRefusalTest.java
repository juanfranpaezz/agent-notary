package com.agentnotary.core.acta;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.NullNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Open item from the 2026-10-05 A1/A2 round: an explicit JSON null on a field the acta schema marks non-nullable was
 * read as the field's default (0 for a long, null for an object or text), so a signed acta whose value was 0 still
 * re-hashed to the signed value and verified PASS after someone replaced the 0 with null. Measured at 082df43: 4 signed
 * actas (payment ledgerEffect.creditPreBalanceMinor; refusal event.amountMinor, ledgerEffect.creditPreBalanceMinor,
 * ledgerEffect.creditPostBalanceMinor). The file a human reads says "no value", the signature covers 0: two meanings,
 * the receipt-versus-signature class. The schema rejects null there, so the parse now refuses it, on every kind of
 * field (integer, string, date-time, boolean, object, array, array item). The schema-driven sweep over every reached
 * position, both directions, is in notary-app ActaStrictParseSchemaAgreementTest. Keys are generated in the tests.
 */
class ActaJsonExplicitNullRefusalTest {

    private static final ObjectMapper M = new ObjectMapper();

    /** The literal, not ActaJson's constant, so this test compiles (and runs red) against the pre-fix build. */
    private static final String TYPE_MISMATCH_CODE = "ACTA_JSON_TYPE_MISMATCH";

    private static ObjectNode payment() throws Exception {
        return (ObjectNode) M.readTree(ActaJson.toJson(ActaJsonRefusalNullKeyTest.v5Payment()));
    }

    private static ObjectNode refusal() throws Exception {
        return (ObjectNode) M.readTree(ActaJson.toJson(ActaJsonRefusalNullKeyTest.v5Refusal()));
    }

    private static String withNull(ObjectNode base, String pointer) {
        ObjectNode copy = base.deepCopy();
        int cut = pointer.lastIndexOf('/');
        JsonNode parent = copy.at(pointer.substring(0, cut));
        String last = pointer.substring(cut + 1);
        if (parent.isArray()) {
            assertTrue(parent.size() > Integer.parseInt(last), "precondition: " + pointer + " present");
            ((ArrayNode) parent).set(Integer.parseInt(last), NullNode.getInstance());
        } else {
            assertTrue(parent.has(last) && !parent.get(last).isNull(),
                    "precondition: " + pointer + " present and not null in the genuine acta");
            ((ObjectNode) parent).putNull(last);
        }
        return copy.toString();
    }

    private static void assertNullRefused(String json, String what) {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> ActaJson.fromJson(json),
                "fires: " + what + " set to an explicit null must be refused, it was read as a default value");
        assertTrue(e.getMessage().startsWith(TYPE_MISMATCH_CODE) && e.getMessage().contains("null"),
                what + " -> " + e.getMessage());
    }

    /** The 4 cases that verified OVERALL PASS at 082df43: the signed value was 0, and null was read as that 0. */
    @ParameterizedTest(name = "{0} {1} <- null")
    @CsvSource(delimiter = '|', value = {
            "payment|/ledgerEffect/creditPreBalanceMinor",
            "refusal|/event/amountMinor",
            "refusal|/ledgerEffect/creditPreBalanceMinor",
            "refusal|/ledgerEffect/creditPostBalanceMinor",
    })
    void signedZeroReplacedByNullIsRefused(String doc, String pointer) throws Exception {
        ObjectNode base = doc.equals("payment") ? payment() : refusal();
        assertTrue(base.at(pointer).isIntegralNumber() && base.at(pointer).asLong() == 0L,
                "precondition: the signed value at " + pointer + " is the integer 0");
        assertNullRefused(withNull(base, pointer), doc + " " + pointer);
    }

    /** One case per JSON kind and Java target type the acta parse uses. */
    @ParameterizedTest(name = "payment {0} <- null")
    @ValueSource(strings = {
            "/chainSeq",                                      // long
            "/maxTimestampSkewSeconds",                       // long
            "/rollingWindowCountIncludingThis",               // Integer
            "/rollingWindowTotalMinorIncludingThis",          // Long
            "/mandateSnapshot/version",                       // int
            "/mandateSnapshot/rollingWindowMaxCount",         // Integer
            "/event/amountMinor",                             // long, signed value 70000
            "/actaId",                                        // String
            "/event/currency",                                // String
            "/mandateSnapshot/capTimeZone",                   // String
            "/notaryTimestamp",                               // Instant (an NPE in the verifier at 082df43)
            "/event/occurredAt",                              // Instant
            "/mandateSnapshot/validUntil",                    // Instant
            "/approvalFirstUse",                              // boolean
            "/counterpartyNewUnderMandate",                   // Boolean
            "/mandateSnapshot/newCounterpartyRequiresApproval", // Boolean
            "/event",                                         // object
            "/ledgerEffect",                                  // object
            "/ledgerEffect/debitAccountRef",                  // nested object
            "/mandateSnapshot",                               // object
            "/verdicts",                                      // array
            "/verdicts/0",                                    // array item (object)
            "/verdicts/0/pass",                               // boolean inside an array item
            "/mandateSnapshot/allowedCurrencies",             // array
            "/mandateSnapshot/allowedCurrencies/0",           // array item (string)
    })
    void everyNonNullableKindRefusesAnExplicitNull(String pointer) throws Exception {
        assertNullRefused(withNull(payment(), pointer), "payment " + pointer);
    }

    @ParameterizedTest(name = "refusal {0} <- null")
    @ValueSource(strings = {"/refusal/attemptedAmountMinor", "/refusal/code", "/refusal/ledgerEventRef"})
    void refusalFactsRefuseAnExplicitNull(String pointer) throws Exception {
        assertNullRefused(withNull(refusal(), pointer), "refusal " + pointer);
    }

    /** Does-not-fire: the genuine actas carry explicit nulls only where the schema allows them, and still verify. */
    @Test
    void controlGenuineActasWithTheirAllowedNullsParseAndVerify() throws Exception {
        for (ObjectNode doc : new ObjectNode[] {payment(), refusal()}) {
            assertTrue(doc.get("railTimestampOrNull").isNull() && doc.get("approvalOrNull").isNull()
                    && doc.get("railConfirmationOrNull").isNull() && doc.get("bodyErasedAt").isNull()
                    && doc.get("mandateSnapshot").get("approvalRequiredThresholdMinor").isNull(),
                    "precondition: the genuine acta carries explicit nulls at schema-nullable positions");
            ActaRecord r = ActaJson.fromJson(doc.toString());
            assertTrue(ActaOfflineVerifier.verify(r, Base64.getDecoder().decode(r.notaryPublicKeyBase64()))
                    .overallPass(), "genuine " + r.actaId() + " verifies PASS");
        }
    }

    /** Does-not-fire: a schema-nullable field set to null parses (the signature may then fail; that is not a parse
     *  refusal and is not asserted here). */
    @ParameterizedTest(name = "payment {0} <- null parses")
    @ValueSource(strings = {"/clientActionRefOrNull", "/event/railReference", "/event/agentIntentHash"})
    void controlSchemaNullableFieldSetToNullStillParses(String pointer) throws Exception {
        String json = withNull(payment(), pointer);
        ActaRecord r = assertDoesNotThrow(() -> ActaJson.fromJson(json), pointer + " is nullable in the schema");
        JsonNode reread = M.readTree(ActaJson.toJson(r)).at(pointer);
        assertTrue(reread.isNull() || reread.isMissingNode(), pointer + " parsed as null, got " + reread);
    }
}
