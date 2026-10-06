package com.agentnotary.core.acta;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.math.BigDecimal;
import java.util.function.Consumer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * Verifier 2026-10-05 D2 / action A2. Jackson coerced values the acta schema rejects: a payment signed for 70000
 * whose JSON reads 70000.5 (truncated) or "70000" (string) re-hashed to the signed value and verified PASS, so the
 * receipt a human reads and the value the signature covers differed. The parse is now strict where the schema is:
 * integer fields take JSON numbers with an integral value only, string fields take JSON strings only, date-time
 * fields take date-time strings only, boolean fields take JSON booleans only. An integral-valued number such as
 * 70000.0 is still accepted, because JSON Schema 2020-12 counts it as an integer and it has one meaning.
 */
class ActaJsonStrictScalarTypesTest {

    private static final ObjectMapper M = new ObjectMapper();

    private static ObjectNode payment() throws Exception {
        return (ObjectNode) M.readTree(ActaJson.toJson(ActaJsonRefusalNullKeyTest.v5Payment()));
    }

    private static ObjectNode refusal() throws Exception {
        return (ObjectNode) M.readTree(ActaJson.toJson(ActaJsonRefusalNullKeyTest.v5Refusal()));
    }

    /** The literal, not ActaJson's constant, so this test compiles (and runs red) against the pre-fix build. */
    private static final String TYPE_MISMATCH_CODE = "ACTA_JSON_TYPE_MISMATCH";

    private static byte[] pub() throws Exception {
        return java.util.Base64.getDecoder().decode(payment().get("notaryPublicKeyBase64").asText());
    }

    private static void assertTypeRefused(ObjectNode doc, String what) {
        String json = doc.toString();
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> ActaJson.fromJson(json),
                "fires: " + what + " must be refused, it was coerced");
        assertTrue(e.getMessage().startsWith(TYPE_MISMATCH_CODE), what + " -> " + e.getMessage());
    }

    private static ObjectNode edit(ObjectNode base, Consumer<ObjectNode> change) {
        ObjectNode copy = base.deepCopy();
        change.accept(copy);
        return copy;
    }

    @Test
    void signedPaymentAmountEditedToAStringIsRefused() throws Exception {
        assertTypeRefused(edit(payment(), d -> ((ObjectNode) d.get("event")).put("amountMinor", "70000")),
                "event.amountMinor \"70000\"");
    }

    @Test
    void signedPaymentAmountEditedToANonIntegralNumberIsRefused() throws Exception {
        assertTypeRefused(edit(payment(), d -> ((ObjectNode) d.get("event")).put("amountMinor",
                new BigDecimal("70000.5"))), "event.amountMinor 70000.5");
    }

    @Test
    void signedRefusalAmountEditedToAStringOrANonIntegralNumberIsRefused() throws Exception {
        assertTypeRefused(edit(refusal(), d -> ((ObjectNode) d.get("refusal")).put("attemptedAmountMinor",
                "1300000")), "refusal.attemptedAmountMinor \"1300000\"");
        assertTypeRefused(edit(refusal(), d -> ((ObjectNode) d.get("refusal")).put("attemptedAmountMinor",
                new BigDecimal("1300000.5"))), "refusal.attemptedAmountMinor 1300000.5");
    }

    /** One case per Java target type the acta parse uses: long, Long, int, Integer, String, Set element, Instant,
     *  boolean, Boolean. The schema-driven sweep over every typed field is in notary-app,
     *  ActaStrictParseSchemaAgreementTest. */
    @ParameterizedTest(name = "{0} <- {1}")
    @CsvSource(delimiter = '|', value = {
            "/chainSeq|\"1\"",
            "/chainSeq|1.5",
            "/chainSeq|true",
            "/rollingWindowTotalMinorIncludingThis|\"70000\"",
            "/rollingWindowCountIncludingThis|1.5",
            "/mandateSnapshot/version|\"1\"",
            "/mandateSnapshot/rollingWindowMaxCount|\"10\"",
            "/ledgerEffect/creditPostBalanceMinor|70000.5",
            "/actaId|12345",
            "/event/counterpartyId|false",
            "/event/currency|1.5",
            "/mandateSnapshot/allowedCurrencies/0|840",
            "/notaryTimestamp|1791223200",
            "/notaryTimestamp|1791223200.5",
            "/notaryTimestamp|\"1791223200\"",
            "/event/occurredAt|\"1791223140000\"",
            "/approvalFirstUse|\"true\"",
            "/railTransactionFirstUse|1",
            "/counterpartyNewUnderMandate|\"false\"",
            "/mandateSnapshot/newCounterpartyRequiresApproval|0",
    })
    void everyJavaTargetTypeRefusesTheSchemaRejectedShape(String pointer, String literal) throws Exception {
        ObjectNode doc = payment();
        JsonNode value = M.readTree(literal);
        int cut = pointer.lastIndexOf('/');
        JsonNode parent = doc.at(pointer.substring(0, cut));
        String last = pointer.substring(cut + 1);
        if (parent.isArray()) {
            ((ArrayNode) parent).set(Integer.parseInt(last), value);
        } else {
            assertTrue(parent.has(last), "precondition: " + pointer + " present in the genuine acta");
            ((ObjectNode) parent).set(last, value);
        }
        assertTypeRefused(doc, pointer + " <- " + literal);
    }

    @Test
    void controlIntegralValuedNumberIsAcceptedAndStillVerifies() throws Exception {
        ObjectNode doc = edit(payment(), d -> ((ObjectNode) d.get("event")).put("amountMinor",
                new BigDecimal("70000.0")));
        ActaRecord parsed = ActaJson.fromJson(doc.toString());
        assertEquals(70_000L, parsed.event().amountMinor());
        assertTrue(ActaOfflineVerifier.verify(parsed, pub()).overallPass(),
                "does-not-fire: 70000.0 is the integer 70000 under JSON Schema 2020-12");
    }

    @Test
    void controlGenuinePaymentAndRefusalParseAndVerify() throws Exception {
        assertTrue(ActaOfflineVerifier.verify(ActaJson.fromJson(payment().toString()), pub()).overallPass());
        ActaRecord r = ActaJson.fromJson(refusal().toString());
        assertTrue(ActaOfflineVerifier.verify(r, java.util.Base64.getDecoder().decode(r.notaryPublicKeyBase64()))
                .overallPass());
    }
}
