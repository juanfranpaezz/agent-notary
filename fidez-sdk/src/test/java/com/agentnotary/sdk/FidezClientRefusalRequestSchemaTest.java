package com.agentnotary.sdk;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.List;
import java.util.function.Consumer;
import org.junit.jupiter.api.Test;

/**
 * F-1 (coder report _coder-fidez-p3f2-refusal-ingest-2026-10-06): FidezClient.submitAction validates every outgoing
 * request against fidez-action-event-request.schema.json before sending it, and that schema had no refusal property
 * (additionalProperties false), so an SDK user could not send the refusal receipt the notary accepts since P3-F-2.
 * The body below has the shape of the server records ActionEventRequest + RefusalRequest (the same fields
 * RefusalIngestAuditChainHttpTest posts and the running notary answers 201 to); the malformed variants are the ones
 * the server refuses with a 400 (RefusalFacts.isRefusal).
 */
class FidezClientRefusalRequestSchemaTest {

    private static final String REFUSAL_REQUEST = "{\"mandateId\":\"m-f1\",\"mandateVersion\":1,"
            + "\"actionType\":\"refusal\",\"counterpartyId\":\"vendor-f1\",\"amountMinor\":0,\"currency\":\"USD\","
            + "\"railReference\":\"proposal-7\",\"agentIntentHash\":\"intent-proposal-7\","
            + "\"occurredAt\":\"2026-10-06T12:00:00Z\",\"clientActionRef\":\"proposal:7:refusal:1\","
            + "\"refusal\":{\"code\":\"OVER_DAILY_CAP\",\"attemptedAmountMinor\":750000,\"attemptedAsset\":\"USD\","
            + "\"ledgerEventRef\":\"ledger-evt-f1\"}}";

    private static ObjectNode request() {
        return (ObjectNode) FidezSchemas.parse(REFUSAL_REQUEST).deepCopy();
    }

    private static List<String> violations(Consumer<ObjectNode> change) {
        ObjectNode r = request();
        change.accept(r);
        return FidezSchemas.violations(FidezSchemas.ACTION_EVENT_REQUEST, r);
    }

    @Test
    void aWellFormedRefusalRequestPassesTheCheckFidezClientRunsBeforeSending() {
        assertEquals(List.of(), FidezSchemas.violations(FidezSchemas.ACTION_EVENT_REQUEST, REFUSAL_REQUEST));
        JsonNode body = FidezSchemas.parse(REFUSAL_REQUEST);
        assertDoesNotThrow(() -> FidezSchemas.requireValid(FidezSchemas.ACTION_EVENT_REQUEST, body,
                "the action event this client was about to submit"));
    }

    @Test
    void controlMalformedRefusalsAreStillRejectedBeforeSending() {
        assertFalse(violations(r -> ((ObjectNode) r.get("refusal")).put("note", "x")).isEmpty(), "extra key");
        assertFalse(violations(r -> ((ObjectNode) r.get("refusal")).remove("code")).isEmpty(), "missing code");
        assertFalse(violations(r -> ((ObjectNode) r.get("refusal")).put("code", "")).isEmpty(), "empty code");
        assertFalse(violations(r -> ((ObjectNode) r.get("refusal")).put("attemptedAmountMinor", 0)).isEmpty(),
                "attemptedAmountMinor 0");
        assertFalse(violations(r -> ((ObjectNode) r.get("refusal")).put("attemptedAmountMinor", "750000")).isEmpty(),
                "attemptedAmountMinor as a string");
        assertFalse(violations(r -> r.put("actionType", "payment")).isEmpty(), "refusal facts on a payment");
        assertFalse(violations(r -> r.put("amountMinor", 70000)).isEmpty(), "refusal facts with money moving");
        assertFalse(violations(r -> r.putNull("refusal")).isEmpty(), "refusal null (the notary never emits it)");
        ObjectNode bad = request();
        bad.put("actionType", "payment");
        assertThrows(RuntimeException.class, () -> FidezSchemas.requireValid(FidezSchemas.ACTION_EVENT_REQUEST,
                bad, "the action event this client was about to submit"));
    }

    @Test
    void controlAPaymentWithoutRefusalFactsIsUnchanged() {
        assertEquals(List.of(), violations(r -> {
            r.remove("refusal");
            r.put("actionType", "payment");
            r.put("amountMinor", 70000);
        }));
    }
}
