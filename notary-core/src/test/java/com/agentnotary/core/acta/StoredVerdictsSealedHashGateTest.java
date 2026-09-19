package com.agentnotary.core.acta;

import static com.agentnotary.core.TestFixtures.NOW;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.TestFixtures;
import com.agentnotary.core.ledger.LedgerEffect;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.sign.BcMlDsaSigner;
import com.agentnotary.core.verifier.InvariantVerifier;
import com.agentnotary.core.verifier.Verdict;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/**
 * PERMANENT REGRESSION TESTS for finding N1 of the 2026-09-17 21:45 fresh-context verification (attack
 * V7, mutation survivor M3): <b>the sealed hash did not gate the {@code verdicts[]} array an acta
 * CARRIES.</b>
 *
 * <p>Measured on the packaged {@code acta-verify.jar}, on a real signed acta: a verdict {@code detail}
 * rewritten to {@code "... == 999999"}, a verdict {@code pass} flipped, and a verdict {@code code}
 * rewritten to {@code TOTALLY_FINE} each printed {@code HASH_INTEGRITY PASS}, {@code SIGNATURE PASS},
 * {@code OVERALL: PASS}, exit 0. Cause: {@code ActaOfflineVerifier} rebuilt the verdict digest from six
 * RE-DERIVED verdicts and never read {@code record.verdicts()}, so the displayed array was covered by
 * nothing on the offline path - and with the digest removed from {@code sealedHash} altogether (mutant
 * M3) the whole suite stayed green.
 *
 * <p>Every tamper below is applied to the acta's JSON TEXT and read back through {@code ActaJson} -
 * the shape an attacker actually has, a signed file on disk - through a helper that REFUSES to proceed
 * when the pattern did not match (a tamper that did not apply is not evidence). Each test asserts TWO
 * legs: the named {@code STORED_VERDICTS_MISMATCH} failure, and the CRYPTO leg - the recomputed
 * {@code CHAIN_CONTINUITY} verdict failing {@code CHAIN_HASH_TAMPERED} because the sealed hash over the
 * CARRIED array no longer equals the signed hash. The second leg is what kills M3: under M3 the sealed
 * hash ignores the digest, so it would still recompute and that assertion fails.
 */
class StoredVerdictsSealedHashGateTest {

    private static ActaRecord buildPassingActa(KeyPair keyPair) {
        BcMlDsaSigner signer = new BcMlDsaSigner(keyPair);
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        ActionEventCore event = TestFixtures.event("vendor-a", 4_000L, "USD", NOW);
        LedgerEffect ledgerEffect = TestFixtures.ledgerEffect(100_000L, 4_000L);
        return ActaBuilder.build("acta-1", NOW, null, mandate, event, null, null, 4_000L, ledgerEffect,
                InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS, ActaCanonical.GENESIS_HASH, 1L, signer);
    }

    /** Replaces the FIRST match, and fails the test if the pattern is absent or the text is unchanged. */
    private static String mustReplaceFirst(String json, String regex, String replacement) {
        Matcher m = Pattern.compile(regex).matcher(json);
        assertTrue(m.find(), "test setup: the tamper pattern must be present in the acta JSON: " + regex);
        String out = m.replaceFirst(Matcher.quoteReplacement(replacement));
        assertNotEquals(json, out, "test setup: the tamper must change the file text");
        return out;
    }

    private static ActaOfflineVerifier.Outcome verifyTamperedJson(KeyPair keyPair, ActaRecord acta,
                                                                  String regex, String replacement) {
        String tampered = mustReplaceFirst(ActaJson.toJson(acta), regex, replacement);
        return ActaOfflineVerifier.verify(ActaJson.fromJson(tampered), keyPair.getPublic().getEncoded());
    }

    /** The two legs every tamper must trip. */
    private static void assertTheGateFires(ActaOfflineVerifier.Outcome outcome) {
        assertFalse(outcome.hashIntegrityOk(), outcome.hashIntegrityDetail());
        assertTrue(outcome.hashIntegrityDetail().contains("STORED_VERDICTS_MISMATCH"), outcome.hashIntegrityDetail());
        assertTrue(outcome.hashIntegrityDetail().contains("CHAIN_HASH_TAMPERED"),
                "the detail must say the carried array is not what was signed: " + outcome.hashIntegrityDetail());
        Verdict chain = outcome.recomputedVerdicts().stream()
                .filter(v -> v.rule().equals(InvariantVerifier.CHAIN_CONTINUITY)).findFirst().orElseThrow();
        assertFalse(chain.pass(), chain.toString());
        assertEquals("CHAIN_HASH_TAMPERED", chain.code(),
                "CRYPTO leg (kills M3): the sealed hash over the CARRIED verdicts must not recompute: " + chain);
        assertFalse(outcome.overallPass());
    }

    // ---- DOES NOT FIRE ----

    @Test
    void untamperedActa_verifiesClean_andTheGateIsSilent() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaRecord acta = ActaJson.fromJson(ActaJson.toJson(buildPassingActa(keyPair)));

        ActaOfflineVerifier.Outcome outcome = ActaOfflineVerifier.verify(acta, keyPair.getPublic().getEncoded());

        assertTrue(outcome.hashIntegrityOk(), outcome.hashIntegrityDetail());
        assertTrue(outcome.overallPass(), outcome.toString());
        assertFalse(outcome.hashIntegrityDetail().contains("STORED_VERDICTS_MISMATCH"), outcome.hashIntegrityDetail());
    }

    // ---- FIRES: the three shapes the verifier measured on the packaged jar, plus a removal ----

    /** TAMPER A: a verdict DETAIL rewritten on the file. */
    @Test
    void verdictDetailRewrittenOnDisk_failsHashIntegrityByName() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaOfflineVerifier.Outcome outcome = verifyTamperedJson(keyPair, buildPassingActa(keyPair),
                "\"detail\"\\s*:\\s*\"debit total == credit total == the declared amount == 4000\"",
                "\"detail\" : \"debit total == credit total == the declared amount == 999999\"");
        assertTheGateFires(outcome);
    }

    /** TAMPER B: a PASS flag flipped to false on a PASSING acta. The re-derived verdicts all pass, so
     *  before the fix the only thing that could notice was the hash - and the hash never looked. */
    @Test
    void verdictPassFlagFlippedOnDisk_failsHashIntegrityByName() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaRecord acta = buildPassingActa(keyPair);
        assertTrue(acta.allPass(), "test setup: the acta must genuinely pass before the flip");

        ActaOfflineVerifier.Outcome outcome = verifyTamperedJson(keyPair, acta,
                "\"pass\"\\s*:\\s*true", "\"pass\" : false");
        assertTheGateFires(outcome);
    }

    /** TAMPER C: a verdict CODE rewritten to a plausible, pattern-conforming token. */
    @Test
    void verdictCodeRewrittenOnDisk_failsHashIntegrityByName() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaOfflineVerifier.Outcome outcome = verifyTamperedJson(keyPair, buildPassingActa(keyPair),
                "\"code\"\\s*:\\s*\"MONEY_CONSERVED\"", "\"code\" : \"TOTALLY_FINE\"");
        assertTheGateFires(outcome);
    }

    /** TAMPER D: one verdict REMOVED from the carried array (in memory - a JSON object removal is not a
     *  one-pattern edit; the read-back through JSON is still exercised). */
    @Test
    void oneVerdictRemovedFromTheCarriedArray_failsHashIntegrityByName() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaRecord acta = buildPassingActa(keyPair);
        List<Verdict> fiveOfSix = new ArrayList<>(acta.verdicts());
        fiveOfSix.remove(0);
        ActaRecord shortened = withVerdicts(acta, fiveOfSix);

        ActaOfflineVerifier.Outcome outcome = ActaOfflineVerifier.verify(
                ActaJson.fromJson(ActaJson.toJson(shortened)), keyPair.getPublic().getEncoded());
        assertTheGateFires(outcome);
    }

    /** The hash-level statement of the property, with no verifier in between: the signed hash is the
     *  sealed hash over the CARRIED array, and an edited array does not seal to it. Kills M3 directly. */
    @Test
    void theSignedHashIsTheSealedHashOverTheCarriedArray() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaRecord acta = buildPassingActa(keyPair);

        String carriedDigest = ActaCanonical.canonicalVerdictsDigest(acta.verdicts());
        assertEquals(acta.hash(), ActaCanonical.sealedHash(acta.previousHash(), acta.coreHash(), carriedDigest),
                "DOES NOT FIRE: the carried array is exactly what was sealed");

        List<Verdict> edited = new ArrayList<>(acta.verdicts());
        Verdict first = edited.get(0);
        edited.set(0, new Verdict(first.rule(), first.pass(), first.code(), first.detail() + " (edited)"));
        assertNotEquals(acta.hash(), ActaCanonical.sealedHash(acta.previousHash(), acta.coreHash(),
                ActaCanonical.canonicalVerdictsDigest(edited)),
                "FIRES (and kills M3): an edited carried array must not seal to the signed hash");
    }

    private static ActaRecord withVerdicts(ActaRecord a, List<Verdict> verdicts) {
        return new ActaRecord(a.actaId(), a.notaryTimestamp(), a.railTimestampOrNull(), a.mandateSnapshot(),
                a.event(), a.railConfirmationOrNull(), a.approvalOrNull(), a.cumulativeDayTotalMinorIncludingThis(),
                a.ledgerEffect(), a.maxTimestampSkewSeconds(), verdicts, a.previousHash(), a.coreHash(), a.hash(),
                a.signatureAlgorithm(), a.signatureBase64(), a.notaryPublicKeyBase64(), a.evidenceGrade(),
                a.chainSeq(), a.actaFormatVersion(), a.approvalFirstUse(), a.railTransactionFirstUse(),
                a.actaSalt(), a.evidenceSource(), a.bodyErasedAt(), a.clientActionRefOrNull());
    }
}
