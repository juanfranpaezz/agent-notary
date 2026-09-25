package com.agentnotary.core.acta;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.ledger.LedgerAccountRef;
import com.agentnotary.core.ledger.LedgerEffect;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.sign.BcMlDsaSigner;
import com.agentnotary.core.verifier.InvariantVerifier;
import com.agentnotary.core.verifier.Verdict;
import java.security.KeyPair;
import java.time.Instant;
import java.util.Set;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Four-controls Run 3 (manifest AC-3.4 offline half, D-F/D-O): an N1 acta is v5, carries its month total
 * and month key under hash and signature, is re-derived offline from them, and every tamper or format
 * mismatch on those fields FAILS - each case paired with the genuine acta that PASSES.
 */
class ActaFormatV5MonthCapTest {

    private static final String BA = "America/Argentina/Buenos_Aires";
    private static KeyPair keyPair;
    private static BcMlDsaSigner signer;
    /** 02:00 UTC on 1 October is 23:00 on 30 September in Buenos Aires. */
    private static final Instant NOW = Instant.parse("2026-10-01T02:00:00Z");

    @BeforeAll
    static void keys() {
        keyPair = BcMlDsaSigner.generateKeyPair();
        signer = new BcMlDsaSigner(keyPair);
    }

    private static MandateSnapshot snapshot(Long seconds, Long windowMax, Long perMonthMax, String zone) {
        return new MandateSnapshot("mandate-n1", 1, "principal-n1", 5_000_000L, 5_000_000L, Set.of("USD"),
                Set.of(), Set.of(), null, Set.of("cfo-1"), Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2027-01-01T00:00:00Z"), null, seconds, windowMax, null, perMonthMax, zone);
    }

    private static ActaRecord build(MandateSnapshot snapshot, Long rollingTotal, Integer rollingCount, Long monthTotal) {
        ActionEventCore event = new ActionEventCore("pay", "seller-a", 4_000_000L, "USD", "rail-ref", "intent", NOW);
        LedgerEffect effect = new LedgerEffect(LedgerAccountRef.principal("principal-n1", "USD"),
                LedgerAccountRef.counterparty("seller-a", "USD"), 100_000_000L, 96_000_000L, 0L, 4_000_000L);
        return ActaBuilder.build("acta-n1", NOW, null, snapshot, event, null, null, 4_000_000L, effect, 86_400L,
                ActaCanonical.GENESIS_HASH, 1L, signer, true, true, "c3".repeat(32),
                ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, null, false, rollingTotal, rollingCount, monthTotal);
    }

    private static ActaOfflineVerifier.Outcome verifyJson(String json) {
        return ActaOfflineVerifier.verify(ActaJson.fromJson(json), keyPair.getPublic().getEncoded());
    }

    private static Verdict mandate(ActaRecord acta) {
        return acta.verdicts().stream().filter(v -> InvariantVerifier.MANDATE_RESPECTED.equals(v.rule()))
                .findFirst().orElseThrow();
    }

    @Test
    void monthOnlyMandate_isV5_withTotalAndKey_andNoOtherObservation() {
        ActaRecord acta = build(snapshot(null, null, 10_000_000L, BA), null, null, 8_000_000L);
        assertEquals(ActaCanonical.ACTA_FORMAT_VERSION_V5, acta.actaFormatVersion());
        assertEquals(8_000_000L, acta.monthTotalMinorIncludingThis());
        assertEquals("2026-09@" + BA, acta.monthPeriodKey(), "02:00 UTC 1 Oct is still September in BA");
        assertNull(acta.counterpartyNewUnderMandate());
        assertNull(acta.rollingWindowTotalMinorIncludingThis());
        assertEquals("MANDATE_RESPECTED_OK", mandate(acta).code());
        String facts = ActaCanonical.canonicalFacts(acta);
        assertTrue(facts.contains(ActaCanonical.V5_MONTH_CAP_TAIL_TAG));
        assertFalse(facts.contains(ActaCanonical.V5_ROLLING_WINDOW_TAIL_TAG));
        String json = ActaJson.toJson(acta);
        assertFalse(json.contains("rollingWindow") || json.contains("counterpartyNewUnderMandate"), json);
        ActaOfflineVerifier.Outcome ok = verifyJson(json);
        assertTrue(ok.overallPass(), ok.hashIntegrityDetail() + " / " + ok.signatureDetail());
    }

    @Test
    void utcZone_sameInstant_isOctoberKey() {
        ActaRecord acta = build(snapshot(null, null, 10_000_000L, "UTC"), null, null, 4_000_000L);
        assertEquals("2026-10@UTC", acta.monthPeriodKey());
    }

    @Test
    void rollingOnlyMandate_hasNoMonthSegment() {
        ActaRecord acta = build(snapshot(86_400L, 5_000_000L, null, null), 4_000_000L, 1, 999L);
        assertNull(acta.monthTotalMinorIncludingThis(), "not declared: the passed value is ignored");
        assertNull(acta.monthPeriodKey());
        assertFalse(ActaCanonical.canonicalFacts(acta).contains(ActaCanonical.V5_MONTH_CAP_TAIL_TAG));
        assertFalse(ActaJson.toJson(acta).contains("month"));
    }

    @Test
    void genuineMonthFail_offlineReDerivesPerMonthMaxExceeded() {
        ActaRecord failing = build(snapshot(null, null, 10_000_000L, BA), null, null, 12_000_000L);
        assertEquals(InvariantVerifier.PER_MONTH_MAX_EXCEEDED, mandate(failing).code());
        assertFalse(mandate(failing).pass());
        ActaOfflineVerifier.Outcome outcome = verifyJson(ActaJson.toJson(failing));
        assertTrue(outcome.hashIntegrityOk(), outcome.hashIntegrityDetail());
        assertTrue(outcome.signatureOk(), outcome.signatureDetail());
        assertTrue(outcome.recomputedVerdicts().stream().anyMatch(v -> InvariantVerifier.MANDATE_RESPECTED.equals(v.rule())
                        && !v.pass() && InvariantVerifier.PER_MONTH_MAX_EXCEEDED.equals(v.code())),
                String.valueOf(outcome.recomputedVerdicts()));
    }

    @Test
    void totalLoweredToHideTheBreach_failsHashIntegrity() {
        String json = ActaJson.toJson(build(snapshot(null, null, 10_000_000L, BA), null, null, 12_000_000L));
        assertTrue(verifyJson(json).hashIntegrityOk(), "does not fire on the genuine acta");
        String lowered = json.replace("\"monthTotalMinorIncludingThis\" : 12000000",
                "\"monthTotalMinorIncludingThis\" : 8000000");
        assertNotEquals(json, lowered);
        ActaOfflineVerifier.Outcome outcome = verifyJson(lowered);
        assertFalse(outcome.hashIntegrityOk(), "fires: the edited total is under the hash");
        assertFalse(outcome.overallPass());
    }

    @Test
    void monthKeyMovedToAnotherMonth_failsHashIntegrity() {
        String json = ActaJson.toJson(build(snapshot(null, null, 10_000_000L, BA), null, null, 8_000_000L));
        assertTrue(verifyJson(json).overallPass());
        String moved = json.replace("\"monthPeriodKey\" : \"2026-09@", "\"monthPeriodKey\" : \"2026-10@");
        assertNotEquals(json, moved);
        assertFalse(verifyJson(moved).hashIntegrityOk(), "fires: the edited key is under the hash");
    }

    @Test
    void v5WithMonthObservationsStripped_refused() {
        String json = ActaJson.toJson(build(snapshot(null, null, 10_000_000L, BA), null, null, 8_000_000L));
        assertTrue(verifyJson(json).overallPass());
        String stripped = json.replaceAll(",\\s*\"monthTotalMinorIncludingThis\" : \\d+", "")
                .replaceAll(",\\s*\"monthPeriodKey\" : \"[^\"]*\"", "");
        assertNotEquals(json, stripped);
        ActaOfflineVerifier.Outcome outcome = verifyJson(stripped);
        assertFalse(outcome.overallPass());
        assertTrue(outcome.hashIntegrityDetail().contains("ACTA_FORMAT_UNSUPPORTED"), outcome.hashIntegrityDetail());

        String keyOnlyStripped = json.replaceAll(",\\s*\"monthPeriodKey\" : \"[^\"]*\"", "");
        assertNotEquals(json, keyOnlyStripped);
        ActaOfflineVerifier.Outcome half = verifyJson(keyOnlyStripped);
        assertFalse(half.overallPass());
        assertTrue(half.hashIntegrityDetail().contains("ACTA_FORMAT_UNSUPPORTED"), half.hashIntegrityDetail());
    }

    @Test
    void v4WithAddedMonthKey_refusedWhateverItsValue() {
        String json = ActaJson.toJson(build(snapshot(null, null, null, null), null, null, null));
        assertTrue(json.contains(ActaCanonical.ACTA_FORMAT_VERSION + "\""), json);
        assertTrue(verifyJson(json).overallPass(), "does not fire on the genuine v4 acta");

        String nullKey = json.replaceFirst("\\{", "{ \"monthTotalMinorIncludingThis\" : null,");
        RuntimeException refusedAtParse = assertThrows(RuntimeException.class, () -> verifyJson(nullKey));
        assertTrue(String.valueOf(refusedAtParse.getMessage()).contains("ACTA_FORMAT_UNSUPPORTED"),
                refusedAtParse.getMessage());

        String valueKey = json.replaceFirst("\\{", "{ \"monthPeriodKey\" : \"2026-09@UTC\",");
        ActaOfflineVerifier.Outcome outcome = verifyJson(valueKey);
        assertFalse(outcome.overallPass());
        assertTrue(outcome.hashIntegrityDetail().contains("ACTA_FORMAT_UNSUPPORTED"), outcome.hashIntegrityDetail());

        String snapshotNullKey = json.replaceFirst("\"mandateSnapshot\" : \\{", "\"mandateSnapshot\" : { \"capTimeZone\" : null,");
        assertNotEquals(json, snapshotNullKey);
        assertThrows(RuntimeException.class, () -> verifyJson(snapshotNullKey));
    }

    @Test
    void rollingAndMonthDeclared_carriesBoth_rollingCodeMasksMonth_andVerifies() {
        // Both caps breached: first failing clause wins (rolling before month); the month total is recorded.
        ActaRecord acta = build(snapshot(86_400L, 5_000_000L, 10_000_000L, BA), 9_000_000L, 2, 12_000_000L);
        assertEquals(InvariantVerifier.ROLLING_WINDOW_MAX_EXCEEDED, mandate(acta).code());
        assertEquals(12_000_000L, acta.monthTotalMinorIncludingThis());
        String facts = ActaCanonical.canonicalFacts(acta);
        assertTrue(facts.indexOf(ActaCanonical.V5_ROLLING_WINDOW_TAIL_TAG)
                < facts.indexOf(ActaCanonical.V5_MONTH_CAP_TAIL_TAG), "month segment follows rolling segment");
        // A genuine FAIL acta verifies (hash, signature) and re-derives the same code; overallPass is false by
        // design for any acta carrying a FAIL verdict.
        ActaOfflineVerifier.Outcome outcome = verifyJson(ActaJson.toJson(acta));
        assertTrue(outcome.hashIntegrityOk(), outcome.hashIntegrityDetail());
        assertTrue(outcome.signatureOk(), outcome.signatureDetail());
        assertTrue(outcome.recomputedVerdicts().stream().anyMatch(v -> InvariantVerifier.MANDATE_RESPECTED.equals(v.rule())
                        && InvariantVerifier.ROLLING_WINDOW_MAX_EXCEEDED.equals(v.code())),
                String.valueOf(outcome.recomputedVerdicts()));
    }
}
