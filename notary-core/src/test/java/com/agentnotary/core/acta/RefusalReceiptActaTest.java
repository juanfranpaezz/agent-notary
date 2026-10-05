package com.agentnotary.core.acta;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.chain.ChainAuditor;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.ledger.LedgerAccountRef;
import com.agentnotary.core.ledger.LedgerEffect;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.model.RefusalFacts;
import com.agentnotary.core.sign.BcMlDsaSigner;
import com.agentnotary.core.verifier.InvariantVerifier;
import com.agentnotary.core.verifier.Verdict;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.security.KeyPair;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * P3-F refusal receipts (hackathon plan v6 item 8, 2026-10-05). Both refusal goldens are BUILT through
 * {@link ActaBuilder} inside the test (verifier v6-delta A2), so reverting the ActaBuilder version switch (plant ii)
 * or dropping the refusal tail segment (plant i) changes what this test sees. The oracle for a flipped acta is the
 * OVERALL result, not the signature leg (a fact flip leaves the signature over the sealed hash valid).
 */
class RefusalReceiptActaTest {

    static final KeyPair KEYS = BcMlDsaSigner.generateKeyPair();
    static final Instant NOW = Instant.parse("2026-10-05T15:00:00Z");
    static final Instant OCCURRED = Instant.parse("2026-10-05T14:59:30Z");
    static final Instant FROM = Instant.parse("2026-10-01T00:00:00Z");
    static final Instant UNTIL = Instant.parse("2026-12-31T00:00:00Z");
    static final RefusalFacts REFUSAL = new RefusalFacts("PER_TRANSACTION_MAX_EXCEEDED", 1_200_000L, "USD",
            "ledger-event-42");

    static MandateSnapshot controlFreeMandate() {
        return new MandateSnapshot("mandate-refusal", 1, "principal-r", 1_000_000L, 1_500_000L, Set.of("USD"),
                Set.of(), Set.of(), null, Set.of(), FROM, UNTIL);
    }

    static MandateSnapshot allControlsMandate() {
        return new MandateSnapshot("mandate-refusal-k5", 1, "principal-r", 1_000_000L, 5_000_000L, Set.of("USD"),
                Set.of(), Set.of(), null, Set.of(), FROM, UNTIL, Boolean.TRUE, 86_400L, 3_000_000L, 10, 8_000_000L,
                "America/Argentina/Buenos_Aires", 2_000_000L, "CALENDAR_MONTH", null);
    }

    static ActionEventCore refusalEvent() {
        return new ActionEventCore(RefusalFacts.ACTION_TYPE, "seller-a", 0L, "USD", "rail-ref-r", "intent-r", OCCURRED);
    }

    /** No money moved: both legs keep their balances. */
    static LedgerEffect noMovement() {
        return new LedgerEffect(LedgerAccountRef.principal("principal-r", "USD"),
                LedgerAccountRef.counterparty("seller-a", "USD"), 5_000_000L, 5_000_000L, 0L, 0L);
    }

    /** The two goldens of P3-F-3, built through ActaBuilder (the ingest path's builder). */
    static ActaRecord golden(String which) {
        if ("control-free".equals(which)) {
            return ActaBuilder.build("acta-refusal-cf", NOW, null, controlFreeMandate(), refusalEvent(), null, null,
                    0L, noMovement(), 86_400L, ActaCanonical.GENESIS_HASH, 1L, new BcMlDsaSigner(KEYS), true, true,
                    "c3".repeat(32), ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, "proposal:p1:refusal:1",
                    null, null, null, null, null, REFUSAL);
        }
        // All four controls declared; the attempted-inclusive observations are what the ingest path would pass.
        return ActaBuilder.build("acta-refusal-k5", NOW, null, allControlsMandate(), refusalEvent(), null, null,
                1_200_000L, noMovement(), 86_400L, ActaCanonical.GENESIS_HASH, 1L, new BcMlDsaSigner(KEYS), true,
                true, "d4".repeat(32), ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, "proposal:p2:refusal:1",
                Boolean.FALSE, 2_500_000L, 3, 4_000_000L, 2_600_000L, REFUSAL);
    }

    static String flipAttempted(String json) {
        String flipped = json.replace("\"attemptedAmountMinor\" : 1200000", "\"attemptedAmountMinor\" : 1300000");
        assertNotEquals(json, flipped, "the flip must hit the refusal's attempted amount");
        return flipped;
    }

    static String formatReasonOrNull(String json) {
        try {
            return ActaCanonical.formatRejectionReasonOrNull(ActaJson.fromJson(json));
        } catch (RuntimeException e) {
            return String.valueOf(e.getMessage());
        }
    }

    @Test
    void controlFreeRefusalIsV5AndSignsTheRefusalSegment() {
        ActaRecord acta = golden("control-free");
        assertEquals(ActaCanonical.ACTA_FORMAT_VERSION_V5, acta.actaFormatVersion(), "plan v6 N23: a refusal is v5");
        String facts = ActaCanonical.canonicalFacts(acta);
        assertTrue(facts.contains(ActaCanonical.V5_REFUSAL_TAIL_TAG), facts);
        assertTrue(acta.allPass(), "failing: " + acta.failingRules() + " " + acta.verdicts());
    }

    @ParameterizedTest
    @ValueSource(strings = {"control-free", "all-controls"})
    void genuineRefusalVerifiesPass_flippedAttemptedAmountFailsOverall(String which) {
        ActaRecord acta = golden(which);
        assertEquals(ActaCanonical.ACTA_FORMAT_VERSION_V5, acta.actaFormatVersion());
        assertEquals(REFUSAL, acta.refusal());
        byte[] key = KEYS.getPublic().getEncoded();
        String json = ActaJson.toJson(acta);
        ActaRecord parsed = ActaJson.fromJson(json);
        assertEquals(REFUSAL, parsed.refusal(), "the refusal object survives the JSON round trip");

        ActaOfflineVerifier.Outcome genuine = ActaOfflineVerifier.verify(parsed, key);
        assertTrue(genuine.overallPass(), "does not fire: genuine " + which + " " + genuine);
        ChainAuditor.AuditResult genuineChain = ChainAuditor.audit(List.of(parsed), key);
        assertTrue(genuineChain.intact(), "does not fire: genuine chain " + which + " " + genuineChain);

        ActaRecord flipped = ActaJson.fromJson(flipAttempted(json));
        ActaOfflineVerifier.Outcome tampered = ActaOfflineVerifier.verify(flipped, key);
        assertFalse(tampered.overallPass(), "fires: flipped refusal.attemptedAmountMinor " + which + " " + tampered);
        ChainAuditor.AuditResult tamperedChain = ChainAuditor.audit(List.of(flipped), key);
        assertFalse(tamperedChain.intact(), "fires: flipped chain " + which + " " + tamperedChain);

        // ledgerEventRef is NOT echoed in the MANDATE_RESPECTED detail (code, amount and asset are), so only the
        // signed refusal segment can catch this flip: it is the discriminating case for plant (i) on every leg.
        String refFlippedJson = json.replace("\"ledgerEventRef\" : \"ledger-event-42\"",
                "\"ledgerEventRef\" : \"ledger-event-43\"");
        assertNotEquals(json, refFlippedJson);
        ActaRecord refFlipped = ActaJson.fromJson(refFlippedJson);
        assertFalse(ActaOfflineVerifier.verify(refFlipped, key).overallPass(), "fires: flipped ledgerEventRef " + which);
        assertFalse(ChainAuditor.audit(List.of(refFlipped), key).intact(), "fires: flipped ledgerEventRef chain " + which);
    }

    /** Plant (iii), verifier v6-delta N30: the exemption is NARROW - only a refusal escapes the control-tail rule. */
    @Test
    void controlFreeV5ActaThatIsNotARefusalStaysUnsupported() throws Exception {
        String json = ActaJson.toJson(golden("control-free"));
        assertNull(formatReasonOrNull(json), "the control-free refusal itself is accepted");
        ObjectMapper mapper = new ObjectMapper();

        ObjectNode noFacts = (ObjectNode) mapper.readTree(json);
        noFacts.remove("refusal");
        ((ObjectNode) noFacts.get("event")).put("actionType", "payment");
        String payment = formatReasonOrNull(mapper.writeValueAsString(noFacts));
        assertNotNull(payment, "control-free v5 payment must stay refused");
        assertTrue(payment.contains("ACTA_FORMAT_UNSUPPORTED"), payment);

        ObjectNode refusalTypeNoFacts = (ObjectNode) mapper.readTree(json);
        refusalTypeNoFacts.remove("refusal");
        String bare = formatReasonOrNull(mapper.writeValueAsString(refusalTypeNoFacts));
        assertNotNull(bare, "control-free v5 'refusal' without refusal facts must stay refused");
        assertTrue(bare.contains("ACTA_FORMAT_UNSUPPORTED"), bare);

        ObjectNode factsOnPayment = (ObjectNode) mapper.readTree(json);
        ((ObjectNode) factsOnPayment.get("event")).put("actionType", "payment");
        String carried = formatReasonOrNull(mapper.writeValueAsString(factsOnPayment));
        assertNotNull(carried, "refusal facts on a non-refusal event must be refused");
        assertTrue(carried.contains("ACTA_FORMAT_UNSUPPORTED"), carried);
    }

    /** P3-F-1 (notary-core part): the refusal branch of MANDATE_RESPECTED, both ways. */
    @Test
    void mandateRespectedRefusalBranch() {
        MandateSnapshot m = controlFreeMandate();
        Verdict refusal = InvariantVerifier.mandateRespected(m, refusalEvent(), 0L, NOW, 86_400L, noMovement(),
                null, null, null, null, REFUSAL);
        assertTrue(refusal.pass(), refusal.toString());
        assertEquals("REFUSAL_RECORDED", refusal.code());
        assertTrue(refusal.detail().contains("PER_TRANSACTION_MAX_EXCEEDED"), refusal.detail());

        Verdict zeroPayment = InvariantVerifier.mandateRespected(m,
                new ActionEventCore("payment", "seller-a", 0L, "USD", "r", "i", OCCURRED), 0L, NOW, 86_400L,
                noMovement(), null, null, null, null, null);
        assertFalse(zeroPayment.pass());
        assertEquals("INVALID_AMOUNT", zeroPayment.code());

        Verdict refusalWithoutFacts = InvariantVerifier.mandateRespected(m, refusalEvent(), 0L, NOW, 86_400L,
                noMovement(), null, null, null, null, null);
        assertFalse(refusalWithoutFacts.pass());
        assertEquals("INVALID_AMOUNT", refusalWithoutFacts.code());
    }
}
