package com.agentnotary.sdk;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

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

    /**
     * T-FZ-01 round 2 (verifier 2026-10-12, N1): the converse at the request edge. A refusal-typed request with no
     * refusal object passed this schema (violations []) and only the server refused it (400 REFUSAL_FACTS_MALFORMED,
     * nothing posted). The request schema now refuses it before sending, as the acta schema refuses such an acta.
     */
    @Test
    void aRefusalTypedRequestWithoutTheRefusalObjectIsRefusedBeforeSending() {
        List<String> missing = violations(r -> r.remove("refusal"));
        assertFalse(missing.isEmpty(), "fires: refusal-typed request, no refusal object");
        assertTrue(missing.toString().contains("refusal"), "names the missing object: " + missing);
        assertEquals(List.of(), violations(r -> { }), "does-not-fire: the intact refusal request");
        assertEquals(List.of(), violations(r -> {
            r.remove("refusal");
            r.put("actionType", "payment");
            r.put("amountMinor", 70000);
        }), "does-not-fire: a payment carries no refusal object");
        assertEquals(List.of(), violations(r -> {
            r.remove("refusal");
            r.put("actionType", "Refusal");
        }), "does-not-fire: the type is an exact const, as in the acta schema and the gate (verifier N2)");
    }

    @Test
    void controlAPaymentWithoutRefusalFactsIsUnchanged() {
        assertEquals(List.of(), violations(r -> {
            r.remove("refusal");
            r.put("actionType", "payment");
            r.put("amountMinor", 70000);
        }));
    }

    /**
     * T-FZ-01 round 3 (verifier 2026-10-12, N5): the acta schemas and the Java verifier refuse hour 24, minute 60 and
     * second 60 (a genuine leap second included) since round 2, but this request schema had only {@code format:
     * date-time}, which ACCEPTS {@code 2016-12-31T23:59:60Z}: a client could build and send a request whose instant the
     * receipt would later refuse to spell. Its four date-time properties (occurredAt, railTimestamp, and approvedAt /
     * validUntil of humanApproval) now carry the same RFC 3339 pattern as the acta schemas.
     */
    @Test
    void aRequestInstantWithAnInvalidTimeIsRefusedAndAValidOneIsAccepted() {
        String[] refused = {"2016-12-31T23:59:60Z", "2026-10-06T24:00:00Z", "2026-10-06T23:60:00Z",
            "2026-10-06T12:00:60+01:00", "2026-10-06 12:00:00Z", "2026-10-06T12:00:00-00:00", "2026-10-06T12:00:00Z "};
        String[] accepted = {"2026-10-06T12:00:00Z", "2026-10-06T13:00:00+01:00", "2026-10-06T12:00:00.123456789Z",
            "2026-10-06t12:00:00z", "2026-10-06T23:59:59Z", "2026-10-06T00:00:00+00:00"};
        List<String> failures = new java.util.ArrayList<>();
        for (String field : new String[] {"occurredAt", "railTimestamp"}) {
            for (String instant : refused) {
                List<String> v = violations(r -> r.put(field, instant));
                System.out.println("REQUEST-N5|REFUSE|" + field + " <- " + instant + "|" + v);
                if (v.isEmpty() || !v.toString().contains("$." + field + ":")) {
                    failures.add("not refused at " + field + ": " + instant + " -> " + v);
                }
            }
            for (String instant : accepted) {
                List<String> v = violations(r -> r.put(field, instant));
                System.out.println("REQUEST-N5|ACCEPT|" + field + " <- " + instant + "|" + v);
                if (!v.isEmpty()) {
                    failures.add("refused " + field + ": " + instant + " -> " + v);
                }
            }
        }
        for (String field : new String[] {"approvedAt", "validUntil"}) {
            for (String instant : refused) {
                List<String> v = violations(r -> payWithApproval(r, field, instant));
                System.out.println("REQUEST-N5|REFUSE|humanApproval." + field + " <- " + instant + "|" + v);
                if (v.isEmpty() || !v.toString().contains(field + ":")) {
                    failures.add("not refused at humanApproval." + field + ": " + instant + " -> " + v);
                }
            }
            for (String instant : accepted) {
                List<String> v = violations(r -> payWithApproval(r, field, instant));
                if (!v.isEmpty()) {
                    failures.add("refused humanApproval." + field + ": " + instant + " -> " + v);
                }
            }
        }
        assertEquals(List.of(), failures);
    }

    @Test
    void controlTheApprovalRequestWithValidInstantsIsAcceptedAndNullInstantsStillAre() {
        assertEquals(List.of(), violations(r -> payWithApproval(r, "approvedAt", "2026-10-06T12:00:00Z")));
        assertEquals(List.of(), violations(r -> {
            r.putNull("occurredAt");
            r.putNull("railTimestamp");
        }), "a null instant is still allowed where the schema allows null");
    }

    /** The refusal request turned into a payment request that carries a humanApproval, with one instant replaced. */
    private static void payWithApproval(ObjectNode r, String field, String instant) {
        r.remove("refusal");
        r.put("actionType", "payment");
        r.put("amountMinor", 70000);
        ObjectNode approval = r.putObject("humanApproval");
        approval.put("approvalId", "appr-1");
        approval.put("approverId", "human-1");
        approval.put("approvedAt", "2026-10-06T11:00:00Z");
        approval.put("validUntil", "2026-10-06T23:00:00Z");
        approval.put("mandateId", "m-f1");
        approval.put("mandateVersion", 1);
        approval.put("counterpartyId", "vendor-f1");
        approval.put("amountMinor", 70000);
        approval.put("currency", "USD");
        approval.put(field, instant);
    }
}
