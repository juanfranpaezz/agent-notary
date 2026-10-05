package com.agentnotary.core.acta;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.ledger.LedgerAccountRef;
import com.agentnotary.core.ledger.LedgerEffect;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.model.RefusalFacts;
import com.agentnotary.core.sign.BcMlDsaSigner;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.security.KeyPair;
import java.time.Instant;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * Verifier 2026-10-05 D1 / action A1. A genuine signed v5 PAYMENT acta whose JSON was edited to carry
 * {@code "refusal": null} is refused by the acta schema (refusal must be an object) but Java parsed the null to an
 * absent field, the record re-hashed clean and the CLI printed OVERALL PASS. Before the P3-F leg the key was an
 * unknown property and was refused. The {@code refusal} key may appear only with a refusal object, never as null.
 * All keys are generated in the test; no key file is read.
 */
class ActaJsonRefusalNullKeyTest {

    private static final ObjectMapper M = new ObjectMapper();
    private static final KeyPair KEYS = BcMlDsaSigner.generateKeyPair();
    private static final byte[] PUB = KEYS.getPublic().getEncoded();
    private static final Instant NOW = Instant.parse("2026-10-05T18:00:00Z");
    private static final Instant OCC = Instant.parse("2026-10-05T17:59:00Z");
    private static final Instant FROM = Instant.parse("2026-10-01T00:00:00Z");
    private static final Instant UNTIL = Instant.parse("2026-12-31T00:00:00Z");

    private static MandateSnapshot controlFree() {
        return new MandateSnapshot("m-a1", 1, "pr-a1", 1_000_000L, 1_500_000L, Set.of("USD"),
                Set.of(), Set.of(), null, Set.of(), FROM, UNTIL);
    }

    private static MandateSnapshot allControls() {
        return new MandateSnapshot("m-a1-k5", 1, "pr-a1", 1_000_000L, 5_000_000L, Set.of("USD"),
                Set.of(), Set.of(), null, Set.of(), FROM, UNTIL, Boolean.TRUE, 86_400L, 3_000_000L, 10, 8_000_000L,
                "America/Argentina/Buenos_Aires", 2_000_000L, "CALENDAR_MONTH", null);
    }

    private static LedgerEffect moved() {
        return new LedgerEffect(LedgerAccountRef.principal("pr-a1", "USD"),
                LedgerAccountRef.counterparty("seller-a1", "USD"), 5_000_000L, 4_930_000L, 0L, 70_000L);
    }

    static ActaRecord v5Payment() {
        ActionEventCore e = new ActionEventCore("payment", "seller-a1", 70_000L, "USD", "rr-a1", "in-a1", OCC);
        return ActaBuilder.build("acta-a1a1a1a1-0000-4000-8000-0000000000a1", NOW, null, allControls(), e, null, null,
                70_000L, moved(), 86_400L, ActaCanonical.GENESIS_HASH, 1L, new BcMlDsaSigner(KEYS), true, true,
                "a1".repeat(32), ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, "proposal:a1:payment:v5",
                Boolean.FALSE, 70_000L, 1, 70_000L, 70_000L, null);
    }

    static ActaRecord v4Payment() {
        ActionEventCore e = new ActionEventCore("payment", "seller-a1", 70_000L, "USD", "rr-a1", "in-a1", OCC);
        return ActaBuilder.build("acta-a1a1a1a1-0000-4000-8000-0000000000a4", NOW, null, controlFree(), e, null, null,
                70_000L, moved(), 86_400L, ActaCanonical.GENESIS_HASH, 1L, new BcMlDsaSigner(KEYS), true, true,
                "a4".repeat(32), ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, "proposal:a1:payment:v4",
                null, null, null, null, null, null);
    }

    static ActaRecord v5Refusal() {
        ActionEventCore e = new ActionEventCore(RefusalFacts.ACTION_TYPE, "seller-a1", 0L, "USD", "rr-r", "in-r", OCC);
        LedgerEffect none = new LedgerEffect(LedgerAccountRef.principal("pr-a1", "USD"),
                LedgerAccountRef.counterparty("seller-a1", "USD"), 5_000_000L, 5_000_000L, 0L, 0L);
        return ActaBuilder.build("acta-a1a1a1a1-0000-4000-8000-0000000000a5", NOW, null, allControls(), e, null, null,
                1_300_000L, none, 86_400L, ActaCanonical.GENESIS_HASH, 1L, new BcMlDsaSigner(KEYS), true, true,
                "a5".repeat(32), ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, "proposal:a1:refusal:v5",
                Boolean.FALSE, 2_400_000L, 3, 3_900_000L, 2_500_000L,
                new RefusalFacts("DAILY_CAP_EXCEEDED", 1_300_000L, "USD", "ledger-ev-a1"));
    }

    private static String withRefusalNull(ActaRecord r) throws Exception {
        ObjectNode doc = (ObjectNode) M.readTree(ActaJson.toJson(r));
        doc.putNull("refusal");
        return doc.toString();
    }

    private static void assertRefusedForRefusalKey(String json) {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> ActaJson.fromJson(json));
        assertTrue(e.getMessage().startsWith("ACTA_FORMAT_UNSUPPORTED"), e.getMessage());
        assertTrue(e.getMessage().contains("refusal"), e.getMessage());
    }

    @Test
    void controlGenuineV5PaymentWithoutTheKeyParsesAndVerifies() {
        ActaRecord parsed = ActaJson.fromJson(ActaJson.toJson(v5Payment()));
        assertEquals(ActaCanonical.ACTA_FORMAT_VERSION_V5, parsed.actaFormatVersion());
        assertNull(parsed.refusal());
        assertTrue(ActaOfflineVerifier.verify(parsed, PUB).overallPass(), "does-not-fire: genuine v5 payment");
    }

    @Test
    void controlGenuineV5RefusalParsesAndVerifies() {
        ActaRecord parsed = ActaJson.fromJson(ActaJson.toJson(v5Refusal()));
        assertTrue(ActaOfflineVerifier.verify(parsed, PUB).overallPass(), "does-not-fire: genuine v5 refusal");
    }

    @Test
    void v5PaymentCarryingRefusalNullIsRefused() throws Exception {
        assertRefusedForRefusalKey(withRefusalNull(v5Payment()));
    }

    @Test
    void v4PaymentCarryingRefusalNullIsRefused() throws Exception {
        assertRefusedForRefusalKey(withRefusalNull(v4Payment()));
    }

    @Test
    void v5RefusalWhoseRefusalObjectIsReplacedByNullIsRefusedAtParse() throws Exception {
        assertRefusedForRefusalKey(withRefusalNull(v5Refusal()));
    }
}
