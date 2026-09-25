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
import java.util.Arrays;
import java.util.Set;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Four-controls Run 1 (dec-189, manifest AC-1.8 and the offline half of AC-1.9): the v5 acta format.
 * v5 iff the mandate declares a control; a v5 acta verifies offline with a real ML-DSA key; every
 * rewrite between v4 and v5, a stripped tail, a flipped observation and an edited carried verdict FAIL.
 */
class ActaFormatV5Test {

    private static KeyPair keyPair;
    private static BcMlDsaSigner signer;
    private static final Instant NOW = Instant.parse("2026-09-25T15:00:00Z");

    @BeforeAll
    static void keys() {
        keyPair = BcMlDsaSigner.generateKeyPair();
        signer = new BcMlDsaSigner(keyPair);
    }

    private static MandateSnapshot snapshot(Boolean n7) {
        return new MandateSnapshot("mandate-v5", 1, "principal-v5", 1_000_000L, 5_000_000L, Set.of("USD"),
                Set.of("seller-new-7"), Set.of(), 200_000L, Set.of("cfo-1"),
                Instant.parse("2026-01-01T00:00:00Z"), Instant.parse("2027-01-01T00:00:00Z"), n7);
    }

    private static ActaRecord build(Boolean n7, Boolean counterpartyNew) {
        ActionEventCore event = new ActionEventCore("pay", "seller-new-7", 100L, "USD", "rail-ref", "intent", NOW);
        LedgerEffect effect = new LedgerEffect(LedgerAccountRef.principal("principal-v5", "USD"),
                LedgerAccountRef.counterparty("seller-new-7", "USD"), 1_000L, 900L, 0L, 100L);
        return ActaBuilder.build("acta-v5", NOW, null, snapshot(n7), event, null, null, 100L, effect, 86_400L,
                ActaCanonical.GENESIS_HASH, 1L, signer, true, true, "c3".repeat(32),
                ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, null, counterpartyNew);
    }

    private static ActaOfflineVerifier.Outcome verifyJson(String json) {
        return ActaOfflineVerifier.verify(ActaJson.fromJson(json), keyPair.getPublic().getEncoded());
    }

    private static Verdict approval(ActaRecord acta) {
        return acta.verdicts().stream().filter(v -> InvariantVerifier.APPROVAL_VALID.equals(v.rule()))
                .findFirst().orElseThrow();
    }

    @Test
    void v5IffControlDeclared() {
        ActaRecord withControl = build(true, false);
        ActaRecord without = build(null, null);
        ActaRecord explicitFalse = build(false, true);

        assertEquals(ActaCanonical.ACTA_FORMAT_VERSION_V5, withControl.actaFormatVersion());
        assertTrue(ActaCanonical.canonicalFacts(withControl).contains(ActaCanonical.V5_CONTROLS_TAIL_TAG));
        assertEquals(ActaCanonical.ACTA_FORMAT_VERSION, without.actaFormatVersion());
        assertFalse(ActaCanonical.canonicalFacts(without).contains(ActaCanonical.V5_CONTROLS_TAIL_TAG));
        assertEquals(ActaCanonical.ACTA_FORMAT_VERSION, explicitFalse.actaFormatVersion(),
                "newCounterpartyRequiresApproval=false is OFF and must stay v4");
        assertNull(explicitFalse.counterpartyNewUnderMandate());
    }

    @Test
    void genuineV5_verifiesOffline_bothWaysOnTheRecordedObservation() {
        ActaRecord passing = build(true, false);
        assertTrue(approval(passing).pass(), approval(passing).detail());
        ActaOfflineVerifier.Outcome ok = verifyJson(ActaJson.toJson(passing));
        assertTrue(ok.overallPass(), ok.hashIntegrityDetail() + " / " + ok.signatureDetail());
        assertTrue(ok.signatureOk());

        String flipped = ActaJson.toJson(passing).replace("\"counterpartyNewUnderMandate\" : false",
                "\"counterpartyNewUnderMandate\" : true");
        assertNotEquals(ActaJson.toJson(passing), flipped, "the planted flip must actually change the file");
        ActaOfflineVerifier.Outcome bad = verifyJson(flipped);
        assertFalse(bad.overallPass());
        assertFalse(bad.hashIntegrityOk(), bad.hashIntegrityDetail());
    }

    @Test
    void genuineV5Fail_offlineReDerivesApprovalMissingNewCounterparty() {
        ActaRecord failing = build(true, true);
        assertEquals(InvariantVerifier.APPROVAL_MISSING_NEW_COUNTERPARTY, approval(failing).code());
        ActaOfflineVerifier.Outcome outcome = verifyJson(ActaJson.toJson(failing));
        assertTrue(outcome.hashIntegrityOk(), outcome.hashIntegrityDetail());
        assertTrue(outcome.signatureOk(), outcome.signatureDetail());
        assertTrue(outcome.recomputedVerdicts().stream().anyMatch(v -> InvariantVerifier.APPROVAL_VALID.equals(v.rule())
                && !v.pass() && InvariantVerifier.APPROVAL_MISSING_NEW_COUNTERPARTY.equals(v.code())),
                String.valueOf(outcome.recomputedVerdicts()));
    }

    @Test
    void carriedVerdictEdited_fails() {
        String json = ActaJson.toJson(build(true, false));
        String edited = json.replace("\"code\" : \"APPROVAL_NOT_REQUIRED\"", "\"code\" : \"APPROVAL_VALID_OK\"");
        assertNotEquals(json, edited);
        assertFalse(verifyJson(edited).overallPass());
    }

    @Test
    void v5RewrittenToV4_fails() {
        String json = ActaJson.toJson(build(true, false));
        String rewritten = json.replace(ActaCanonical.ACTA_FORMAT_VERSION_V5, ActaCanonical.ACTA_FORMAT_VERSION);
        assertNotEquals(json, rewritten);
        ActaOfflineVerifier.Outcome outcome = verifyJson(rewritten);
        assertFalse(outcome.overallPass());
        assertTrue(outcome.hashIntegrityDetail().contains("ACTA_FORMAT_UNSUPPORTED"), outcome.hashIntegrityDetail());
    }

    @Test
    void v5WithTailStripped_fails() {
        String json = ActaJson.toJson(build(true, false));
        String stripped = json.replaceAll(",\\s*\"counterpartyNewUnderMandate\" : (true|false)", "");
        assertNotEquals(json, stripped);
        ActaOfflineVerifier.Outcome outcome = verifyJson(stripped);
        assertFalse(outcome.overallPass());
        assertTrue(outcome.hashIntegrityDetail().contains("ACTA_FORMAT_UNSUPPORTED"), outcome.hashIntegrityDetail());
    }

    @Test
    void v4JsonWithAddedControlKey_refused() {
        String v4 = ActaJson.toJson(build(null, null));
        assertTrue(verifyJson(v4).overallPass(), "control: the untouched v4 acta verifies");

        String withObservation = v4.replaceFirst("\\{", "{ \"counterpartyNewUnderMandate\" : false,");
        ActaOfflineVerifier.Outcome a = verifyJson(withObservation);
        assertFalse(a.overallPass());
        assertTrue(a.hashIntegrityDetail().contains("ACTA_FORMAT_UNSUPPORTED"), a.hashIntegrityDetail());

        String withSnapshotFlag = v4.replaceFirst("\"mandateSnapshot\" : \\{",
                "\"mandateSnapshot\" : { \"newCounterpartyRequiresApproval\" : true,");
        assertNotEquals(v4, withSnapshotFlag);
        ActaOfflineVerifier.Outcome b = verifyJson(withSnapshotFlag);
        assertFalse(b.overallPass());
        assertTrue(b.hashIntegrityDetail().contains("ACTA_FORMAT_UNSUPPORTED"), b.hashIntegrityDetail());

        // Gate amend 2026-09-25 (AC-1.8, "whatever its value"): a null observation, and a snapshot flag of
        // false or null, were DROPPED by the parser (null stays null; false is normalised to absent), so the
        // v4 record re-hashed clean and verified OVERALL PASS with bytes no hash and no signature cover.
        // Each is now refused at parse, by name.
        String[] droppedByTheParser = {
            v4.replaceFirst("\\{", "{ \"counterpartyNewUnderMandate\" : null,"),
            v4.replaceFirst("\"mandateSnapshot\" : \\{",
                    "\"mandateSnapshot\" : { \"newCounterpartyRequiresApproval\" : false,"),
            v4.replaceFirst("\"mandateSnapshot\" : \\{",
                    "\"mandateSnapshot\" : { \"newCounterpartyRequiresApproval\" : null,")
        };
        for (String variant : droppedByTheParser) {
            assertNotEquals(v4, variant);
            IllegalArgumentException refused = assertThrows(IllegalArgumentException.class, () -> verifyJson(variant),
                    "a v4 acta carrying a control key was not refused: " + variant);
            assertTrue(refused.getMessage().startsWith("ACTA_FORMAT_UNSUPPORTED"), refused.getMessage());
        }
    }

    @Test
    void v4AndV5_sameInputs_differentFactsAndDistinctSignatureDomains() {
        ActaRecord v5 = build(true, false);
        ActaRecord v4 = build(null, null);
        assertNotEquals(ActaCanonical.canonicalFacts(v4), ActaCanonical.canonicalFacts(v5));
        assertNotEquals(v4.coreHash(), v5.coreHash());
        assertFalse(Arrays.equals(ActaCanonical.signatureMessage(ActaCanonical.ACTA_FORMAT_VERSION, "h"),
                ActaCanonical.signatureMessage(ActaCanonical.ACTA_FORMAT_VERSION_V5, "h")));
        assertTrue(Arrays.equals(ActaCanonical.signatureMessage("h"),
                ActaCanonical.signatureMessage(ActaCanonical.ACTA_FORMAT_VERSION, "h")),
                "the v4 domain is unchanged");
    }
}
