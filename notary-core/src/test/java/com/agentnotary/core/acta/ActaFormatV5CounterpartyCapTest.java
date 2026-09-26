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
 * Four-controls Run 4 (manifest AC-4.4 offline half, D-F/D-O): an N6 acta is v5, carries its per-counterparty
 * total (and, for CALENDAR_MONTH, its month key) under hash and signature, is re-derived offline from them, and
 * every tamper or format mismatch on those fields FAILS - each case paired with the genuine acta that PASSES.
 */
class ActaFormatV5CounterpartyCapTest {

    private static final String BA = "America/Argentina/Buenos_Aires";
    private static final String CAL = MandateSnapshot.PER_COUNTERPARTY_PERIOD_CALENDAR_MONTH;
    private static final String ROL = MandateSnapshot.PER_COUNTERPARTY_PERIOD_ROLLING;
    private static KeyPair keyPair;
    private static BcMlDsaSigner signer;
    /** 02:00 UTC on 1 October is 23:00 on 30 September in Buenos Aires. */
    private static final Instant NOW = Instant.parse("2026-10-01T02:00:00Z");

    @BeforeAll
    static void keys() {
        keyPair = BcMlDsaSigner.generateKeyPair();
        signer = new BcMlDsaSigner(keyPair);
    }

    private static MandateSnapshot snapshot(Long perMonthMax, String zone, Long cpMax, String cpPeriod, Long cpSeconds) {
        return new MandateSnapshot("mandate-n6", 1, "principal-n6", 5_000_000L, 5_000_000L, Set.of("USD"),
                Set.of(), Set.of(), null, Set.of("cfo-1"), Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2027-01-01T00:00:00Z"), null, null, null, null, perMonthMax, zone, cpMax, cpPeriod,
                cpSeconds);
    }

    private static MandateSnapshot calendar() {
        return snapshot(null, BA, 2_000_000L, CAL, null);
    }

    private static ActaRecord build(MandateSnapshot snapshot, Long monthTotal, Long cpTotal) {
        ActionEventCore event = new ActionEventCore("pay", "seller-d4", 800_000L, "USD", "rail-ref", "intent", NOW);
        LedgerEffect effect = new LedgerEffect(LedgerAccountRef.principal("principal-n6", "USD"),
                LedgerAccountRef.counterparty("seller-d4", "USD"), 100_000_000L, 99_200_000L, 0L, 800_000L);
        return ActaBuilder.build("acta-n6", NOW, null, snapshot, event, null, null, 800_000L, effect, 86_400L,
                ActaCanonical.GENESIS_HASH, 1L, signer, true, true, "d6".repeat(32),
                ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, null, false, null, null, monthTotal, cpTotal);
    }

    private static ActaOfflineVerifier.Outcome verifyJson(String json) {
        return ActaOfflineVerifier.verify(ActaJson.fromJson(json), keyPair.getPublic().getEncoded());
    }

    private static Verdict mandate(ActaRecord acta) {
        return acta.verdicts().stream().filter(v -> InvariantVerifier.MANDATE_RESPECTED.equals(v.rule()))
                .findFirst().orElseThrow();
    }

    private static boolean recomputedCode(ActaOfflineVerifier.Outcome outcome, String code) {
        return outcome.recomputedVerdicts().stream().anyMatch(v -> InvariantVerifier.MANDATE_RESPECTED.equals(v.rule())
                && code.equals(v.code()));
    }

    @Test
    void calendarOnly_isV5_withTotalAndKey_noMonthSegment_verifies() {
        ActaRecord acta = build(calendar(), null, 1_600_000L);
        assertEquals(ActaCanonical.ACTA_FORMAT_VERSION_V5, acta.actaFormatVersion());
        assertEquals(1_600_000L, acta.counterpartyPeriodTotalMinorIncludingThis());
        assertEquals("2026-09@" + BA, acta.counterpartyPeriodKey(), "02:00 UTC 1 Oct is still September in BA");
        assertNull(acta.monthTotalMinorIncludingThis(), "the zone alone does not switch N1 on");
        assertNull(acta.monthPeriodKey());
        assertEquals("MANDATE_RESPECTED_OK", mandate(acta).code());
        String facts = ActaCanonical.canonicalFacts(acta);
        assertTrue(facts.contains(ActaCanonical.V5_COUNTERPARTY_CAP_TAIL_TAG));
        assertFalse(facts.contains(ActaCanonical.V5_MONTH_CAP_TAIL_TAG));
        String json = ActaJson.toJson(acta);
        assertFalse(json.contains("monthTotal") || json.contains("rollingWindow"), json);
        ActaOfflineVerifier.Outcome ok = verifyJson(json);
        assertTrue(ok.overallPass(), ok.hashIntegrityDetail() + " / " + ok.signatureDetail());
    }

    @Test
    void rollingOnly_hasTotal_noKey_verifies() {
        ActaRecord acta = build(snapshot(null, null, 2_000_000L, ROL, 2_592_000L), null, 1_600_000L);
        assertEquals(1_600_000L, acta.counterpartyPeriodTotalMinorIncludingThis());
        assertNull(acta.counterpartyPeriodKey());
        assertFalse(ActaJson.toJson(acta).contains("counterpartyPeriodKey"));
        assertTrue(verifyJson(ActaJson.toJson(acta)).overallPass());
    }

    @Test
    void genuineFail_offlineReDerivesPerCounterpartyMaxExceeded() {
        ActaRecord failing = build(calendar(), null, 2_400_000L);
        assertFalse(mandate(failing).pass());
        assertEquals(InvariantVerifier.PER_COUNTERPARTY_MAX_EXCEEDED, mandate(failing).code());
        ActaOfflineVerifier.Outcome outcome = verifyJson(ActaJson.toJson(failing));
        assertTrue(outcome.hashIntegrityOk(), outcome.hashIntegrityDetail());
        assertTrue(outcome.signatureOk(), outcome.signatureDetail());
        assertTrue(recomputedCode(outcome, InvariantVerifier.PER_COUNTERPARTY_MAX_EXCEEDED),
                String.valueOf(outcome.recomputedVerdicts()));
    }

    @Test
    void totalLoweredToHideTheBreach_failsHashIntegrity() {
        String json = ActaJson.toJson(build(calendar(), null, 2_400_000L));
        assertTrue(verifyJson(json).hashIntegrityOk(), "does not fire on the genuine acta");
        String lowered = json.replace("\"counterpartyPeriodTotalMinorIncludingThis\" : 2400000",
                "\"counterpartyPeriodTotalMinorIncludingThis\" : 1600000");
        assertNotEquals(json, lowered);
        ActaOfflineVerifier.Outcome outcome = verifyJson(lowered);
        assertFalse(outcome.hashIntegrityOk(), "fires: the edited total is under the hash");
        assertFalse(outcome.overallPass());
    }

    @Test
    void zoneEditedOnCounterpartyOnlyCalendarActa_failsHashIntegrity() {
        String json = ActaJson.toJson(build(calendar(), null, 1_600_000L));
        assertTrue(verifyJson(json).overallPass());
        String moved = json.replace("\"capTimeZone\" : \"" + BA + "\"", "\"capTimeZone\" : \"UTC\"");
        assertNotEquals(json, moved);
        assertFalse(verifyJson(moved).hashIntegrityOk(), "fires: the zone of an N6-only cap is under the hash");
    }

    @Test
    void v5WithCounterpartyObservationsStripped_refused() {
        String json = ActaJson.toJson(build(calendar(), null, 1_600_000L));
        assertTrue(verifyJson(json).overallPass());
        String stripped = json.replaceAll(",\\s*\"counterpartyPeriodTotalMinorIncludingThis\" : \\d+", "")
                .replaceAll(",\\s*\"counterpartyPeriodKey\" : \"[^\"]*\"", "");
        assertNotEquals(json, stripped);
        ActaOfflineVerifier.Outcome outcome = verifyJson(stripped);
        assertFalse(outcome.overallPass());
        assertTrue(outcome.hashIntegrityDetail().contains("ACTA_FORMAT_UNSUPPORTED"), outcome.hashIntegrityDetail());

        String keyOnlyStripped = json.replaceAll(",\\s*\"counterpartyPeriodKey\" : \"[^\"]*\"", "");
        assertNotEquals(json, keyOnlyStripped);
        ActaOfflineVerifier.Outcome half = verifyJson(keyOnlyStripped);
        assertFalse(half.overallPass());
        assertTrue(half.hashIntegrityDetail().contains("ACTA_FORMAT_UNSUPPORTED"), half.hashIntegrityDetail());
    }

    @Test
    void rollingActaWithInjectedKey_refused() {
        String json = ActaJson.toJson(build(snapshot(null, null, 2_000_000L, ROL, 2_592_000L), null, 1_600_000L));
        assertTrue(verifyJson(json).overallPass());
        String injected = json.replaceFirst("\\{", "{ \"counterpartyPeriodKey\" : \"2026-09@UTC\",");
        ActaOfflineVerifier.Outcome outcome = verifyJson(injected);
        assertFalse(outcome.overallPass());
        assertTrue(outcome.hashIntegrityDetail().contains("ACTA_FORMAT_UNSUPPORTED"), outcome.hashIntegrityDetail());
    }

    @Test
    void v4WithAddedCounterpartyKey_refusedWhateverItsValue() {
        String json = ActaJson.toJson(build(snapshot(null, null, null, null, null), null, null));
        assertTrue(json.contains(ActaCanonical.ACTA_FORMAT_VERSION + "\""), json);
        assertTrue(verifyJson(json).overallPass(), "does not fire on the genuine v4 acta");

        String nullKey = json.replaceFirst("\\{", "{ \"counterpartyPeriodTotalMinorIncludingThis\" : null,");
        RuntimeException refusedAtParse = assertThrows(RuntimeException.class, () -> verifyJson(nullKey));
        assertTrue(String.valueOf(refusedAtParse.getMessage()).contains("ACTA_FORMAT_UNSUPPORTED"),
                refusedAtParse.getMessage());

        String valueKey = json.replaceFirst("\\{", "{ \"counterpartyPeriodTotalMinorIncludingThis\" : 5,");
        ActaOfflineVerifier.Outcome outcome = verifyJson(valueKey);
        assertFalse(outcome.overallPass());
        assertTrue(outcome.hashIntegrityDetail().contains("ACTA_FORMAT_UNSUPPORTED"), outcome.hashIntegrityDetail());

        String snapshotNullKey = json.replaceFirst("\"mandateSnapshot\" : \\{",
                "\"mandateSnapshot\" : { \"perCounterpartyPeriod\" : null,");
        assertNotEquals(json, snapshotNullKey);
        assertThrows(RuntimeException.class, () -> verifyJson(snapshotNullKey));
    }

    @Test
    void monthAndCounterpartyBreached_monthCodeMasks_bothRecorded_segmentOrder() {
        ActaRecord acta = build(snapshot(10_000_000L, BA, 2_000_000L, CAL, null), 12_000_000L, 2_400_000L);
        assertEquals(InvariantVerifier.PER_MONTH_MAX_EXCEEDED, mandate(acta).code(), "first failing clause wins");
        assertEquals(2_400_000L, acta.counterpartyPeriodTotalMinorIncludingThis());
        assertEquals("2026-09@" + BA, acta.monthPeriodKey());
        String facts = ActaCanonical.canonicalFacts(acta);
        assertTrue(facts.indexOf(ActaCanonical.V5_MONTH_CAP_TAIL_TAG)
                < facts.indexOf(ActaCanonical.V5_COUNTERPARTY_CAP_TAIL_TAG), "N6 segment is last");
        ActaOfflineVerifier.Outcome outcome = verifyJson(ActaJson.toJson(acta));
        assertTrue(outcome.hashIntegrityOk(), outcome.hashIntegrityDetail());
        assertTrue(outcome.signatureOk(), outcome.signatureDetail());
        assertTrue(recomputedCode(outcome, InvariantVerifier.PER_MONTH_MAX_EXCEEDED));
    }

    @Test
    void counterpartyOnlyBreach_underMonthCap_failsCounterpartyCode() {
        ActaRecord acta = build(snapshot(10_000_000L, BA, 2_000_000L, CAL, null), 4_000_000L, 2_400_000L);
        assertEquals(InvariantVerifier.PER_COUNTERPARTY_MAX_EXCEEDED, mandate(acta).code());
        ActaRecord under = build(snapshot(10_000_000L, BA, 2_000_000L, CAL, null), 4_000_000L, 1_600_000L);
        assertEquals("MANDATE_RESPECTED_OK", mandate(under).code());
        assertTrue(mandate(under).detail().contains("calendar-month total, and per-counterparty total")
                || mandate(under).detail().contains("per-counterparty total"), mandate(under).detail());
        assertTrue(verifyJson(ActaJson.toJson(under)).overallPass());
    }
}
