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
 * Four-controls Run 2 (manifest AC-2.7 offline half, D-F/D-O): an N5 acta is v5, carries its two
 * notary observations under hash and signature, is re-derived offline from them, and every tamper or
 * format mismatch on those fields FAILS - each case paired with the genuine acta that PASSES.
 */
class ActaFormatV5RollingWindowTest {

    private static KeyPair keyPair;
    private static BcMlDsaSigner signer;
    private static final Instant NOW = Instant.parse("2026-10-06T00:10:00Z");

    @BeforeAll
    static void keys() {
        keyPair = BcMlDsaSigner.generateKeyPair();
        signer = new BcMlDsaSigner(keyPair);
    }

    private static MandateSnapshot snapshot(Boolean n7, Long seconds, Long maxMinor, Integer maxCount) {
        return new MandateSnapshot("mandate-n5", 1, "principal-n5", 5_000_000L, 5_000_000L, Set.of("USD"),
                Set.of(), Set.of(), null, Set.of("cfo-1"), Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2027-01-01T00:00:00Z"), n7, seconds, maxMinor, maxCount);
    }

    private static ActaRecord build(MandateSnapshot snapshot, Long total, Integer count) {
        ActionEventCore event = new ActionEventCore("pay", "seller-a", 4_900_000L, "USD", "rail-ref", "intent", NOW);
        LedgerEffect effect = new LedgerEffect(LedgerAccountRef.principal("principal-n5", "USD"),
                LedgerAccountRef.counterparty("seller-a", "USD"), 100_000_000L, 95_100_000L, 0L, 4_900_000L);
        return ActaBuilder.build("acta-n5", NOW, null, snapshot, event, null, null, 4_900_000L, effect, 86_400L,
                ActaCanonical.GENESIS_HASH, 1L, signer, true, true, "e7".repeat(32),
                ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, null, false, total, count);
    }

    private static ActaOfflineVerifier.Outcome verifyJson(String json) {
        return ActaOfflineVerifier.verify(ActaJson.fromJson(json), keyPair.getPublic().getEncoded());
    }

    private static Verdict mandate(ActaRecord acta) {
        return acta.verdicts().stream().filter(v -> InvariantVerifier.MANDATE_RESPECTED.equals(v.rule()))
                .findFirst().orElseThrow();
    }

    @Test
    void rollingOnlyMandate_isV5_withObservations_andNoN7Observation() {
        ActaRecord acta = build(snapshot(null, 86_400L, 5_000_000L, null), 4_900_000L, 1);
        assertEquals(ActaCanonical.ACTA_FORMAT_VERSION_V5, acta.actaFormatVersion());
        assertEquals(4_900_000L, acta.rollingWindowTotalMinorIncludingThis());
        assertEquals(1, acta.rollingWindowCountIncludingThis());
        assertNull(acta.counterpartyNewUnderMandate());
        assertTrue(ActaCanonical.canonicalFacts(acta).contains(ActaCanonical.V5_ROLLING_WINDOW_TAIL_TAG));
        String json = ActaJson.toJson(acta);
        assertFalse(json.contains("counterpartyNewUnderMandate"), json);
        ActaOfflineVerifier.Outcome ok = verifyJson(json);
        assertTrue(ok.overallPass(), ok.hashIntegrityDetail() + " / " + ok.signatureDetail());
    }

    @Test
    void n7OnlyMandate_hasNoRollingSegment() {
        ActaRecord acta = build(snapshot(true, null, null, null), 999L, 9);
        assertNull(acta.rollingWindowTotalMinorIncludingThis(), "not declared: the passed value is ignored");
        assertFalse(ActaCanonical.canonicalFacts(acta).contains(ActaCanonical.V5_ROLLING_WINDOW_TAIL_TAG));
        assertFalse(ActaJson.toJson(acta).contains("rollingWindow"));
    }

    @Test
    void genuineRollingFail_offlineReDerivesRollingWindowMaxExceeded() {
        ActaRecord failing = build(snapshot(null, 86_400L, 5_000_000L, null), 9_800_000L, 2);
        assertEquals(InvariantVerifier.ROLLING_WINDOW_MAX_EXCEEDED, mandate(failing).code());
        ActaOfflineVerifier.Outcome outcome = verifyJson(ActaJson.toJson(failing));
        assertTrue(outcome.hashIntegrityOk(), outcome.hashIntegrityDetail());
        assertTrue(outcome.signatureOk(), outcome.signatureDetail());
        assertTrue(outcome.recomputedVerdicts().stream().anyMatch(v -> InvariantVerifier.MANDATE_RESPECTED.equals(v.rule())
                        && !v.pass() && InvariantVerifier.ROLLING_WINDOW_MAX_EXCEEDED.equals(v.code())),
                String.valueOf(outcome.recomputedVerdicts()));
    }

    @Test
    void totalLoweredToHideTheBreach_failsHashIntegrity() {
        String json = ActaJson.toJson(build(snapshot(null, 86_400L, 5_000_000L, null), 9_800_000L, 2));
        assertTrue(verifyJson(json).hashIntegrityOk(), "does not fire on the genuine acta");
        String lowered = json.replace("\"rollingWindowTotalMinorIncludingThis\" : 9800000",
                "\"rollingWindowTotalMinorIncludingThis\" : 4900000");
        assertNotEquals(json, lowered);
        ActaOfflineVerifier.Outcome outcome = verifyJson(lowered);
        assertFalse(outcome.hashIntegrityOk(), "fires: the edited total is under the hash");
        assertFalse(outcome.overallPass());
    }

    @Test
    void v5WithRollingObservationsStripped_refused() {
        String json = ActaJson.toJson(build(snapshot(null, 86_400L, 5_000_000L, 3), 4_900_000L, 1));
        assertTrue(verifyJson(json).overallPass());
        String stripped = json.replaceAll(",\\s*\"rollingWindowTotalMinorIncludingThis\" : \\d+", "")
                .replaceAll(",\\s*\"rollingWindowCountIncludingThis\" : \\d+", "");
        assertNotEquals(json, stripped);
        ActaOfflineVerifier.Outcome outcome = verifyJson(stripped);
        assertFalse(outcome.overallPass());
        assertTrue(outcome.hashIntegrityDetail().contains("ACTA_FORMAT_UNSUPPORTED"), outcome.hashIntegrityDetail());

        String countOnlyStripped = json.replaceAll(",\\s*\"rollingWindowCountIncludingThis\" : \\d+", "");
        assertNotEquals(json, countOnlyStripped);
        ActaOfflineVerifier.Outcome half = verifyJson(countOnlyStripped);
        assertFalse(half.overallPass());
        assertTrue(half.hashIntegrityDetail().contains("ACTA_FORMAT_UNSUPPORTED"), half.hashIntegrityDetail());
    }

    @Test
    void v4WithAddedRollingKey_refusedWhateverItsValue() {
        String json = ActaJson.toJson(build(snapshot(null, null, null, null), null, null));
        assertTrue(json.contains(ActaCanonical.ACTA_FORMAT_VERSION + "\""), json);
        assertTrue(verifyJson(json).overallPass(), "does not fire on the genuine v4 acta");

        String nullKey = json.replaceFirst("\\{", "{ \"rollingWindowTotalMinorIncludingThis\" : null,");
        RuntimeException refusedAtParse = assertThrows(RuntimeException.class, () -> verifyJson(nullKey));
        assertTrue(String.valueOf(refusedAtParse.getMessage()).contains("ACTA_FORMAT_UNSUPPORTED"),
                refusedAtParse.getMessage());

        String valueKey = json.replaceFirst("\\{", "{ \"rollingWindowCountIncludingThis\" : 1,");
        ActaOfflineVerifier.Outcome outcome = verifyJson(valueKey);
        assertFalse(outcome.overallPass());
        assertTrue(outcome.hashIntegrityDetail().contains("ACTA_FORMAT_UNSUPPORTED"), outcome.hashIntegrityDetail());

        String snapshotNullKey = json.replaceFirst("\"mandateSnapshot\" : \\{", "\"mandateSnapshot\" : { \"rollingWindowSeconds\" : null,");
        assertNotEquals(json, snapshotNullKey);
        assertThrows(RuntimeException.class, () -> verifyJson(snapshotNullKey));
    }

    @Test
    void bothControlsDeclared_carriesBothObservations_andVerifies() {
        ActaRecord acta = build(snapshot(true, 3_600L, null, 3), 4_900_000L, 1);
        assertEquals(Boolean.FALSE, acta.counterpartyNewUnderMandate());
        assertEquals(1, acta.rollingWindowCountIncludingThis());
        assertTrue(verifyJson(ActaJson.toJson(acta)).overallPass());
    }
}
