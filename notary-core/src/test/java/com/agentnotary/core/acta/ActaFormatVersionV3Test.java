package com.agentnotary.core.acta;

import static com.agentnotary.core.TestFixtures.NOW;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.TestFixtures;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.sign.BcMlDsaSigner;
import com.agentnotary.core.verifier.InvariantVerifier;
import java.security.KeyPair;
import org.junit.jupiter.api.Test;

/**
 * The acta format moved {@code v2 -> v3} on 2026-09-17 20:25 because the v2 canonical encoding was not
 * uniquely decodable (see {@link ActaCanonicalCollisionTest}). An acta sealed in an OLDER format must be
 * refused BY NAME with a reason, never silently re-hashed under today's field list: silently re-hashing a
 * v2 acta would print PASS for a receipt whose signature could equally well have covered a different
 * document.
 *
 * <p>This fires all four ways: v1 (no version at all) refused, v2 refused by name, an unknown future
 * version refused, and v3 accepted.
 */
class ActaFormatVersionV3Test {

    private static ActaRecord freshActa(KeyPair keyPair) {
        BcMlDsaSigner signer = new BcMlDsaSigner(keyPair);
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        return ActaBuilder.build("acta-v3", NOW, null, mandate,
                TestFixtures.event("vendor-a", 4_000L, "USD", NOW), null, null, 4_000L,
                TestFixtures.ledgerEffect(100_000L, 4_000L),
                InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS, ActaCanonical.GENESIS_HASH, 1L, signer);
    }

    private static ActaRecord withDeclaredFormat(ActaRecord a, String format) {
        return new ActaRecord(a.actaId(), a.notaryTimestamp(), a.railTimestampOrNull(), a.mandateSnapshot(),
                a.event(), a.railConfirmationOrNull(), a.approvalOrNull(),
                a.cumulativeDayTotalMinorIncludingThis(), a.ledgerEffect(), a.maxTimestampSkewSeconds(),
                a.verdicts(), a.previousHash(), a.coreHash(), a.hash(), a.signatureAlgorithm(),
                a.signatureBase64(), a.notaryPublicKeyBase64(), a.evidenceGrade(), a.chainSeq(),
                format, a.approvalFirstUse(), a.railTransactionFirstUse(),
                a.actaSalt(), a.evidenceSource(), a.bodyErasedAt(), a.clientActionRefOrNull());
    }

    @Test
    void thisBuildDeclaresV3_andItsSignatureDomainMovedInLockstep() {
        assertEquals("agent-notary-acta/v3", ActaCanonical.ACTA_FORMAT_VERSION);
        assertEquals("agent-notary:acta:v3:", ActaCanonical.SIGNATURE_DOMAIN);
        assertTrue(new String(ActaCanonical.signatureMessage("f".repeat(64)),
                java.nio.charset.StandardCharsets.UTF_8).startsWith("agent-notary:acta:v3:"));
    }

    @Test
    void aFreshActaDeclaresV3_andIsAccepted() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaRecord acta = freshActa(keyPair);

        assertEquals("agent-notary-acta/v3", acta.actaFormatVersion());
        assertNull(ActaCanonical.formatRejectionReasonOrNull(acta));
        assertTrue(ActaOfflineVerifier.verify(acta, keyPair.getPublic().getEncoded()).overallPass());
    }

    /** A v1 acta is byte-exactly one with NO {@code actaFormatVersion} field. */
    @Test
    void aV1Acta_isRefusedByName() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaRecord v1 = withDeclaredFormat(freshActa(keyPair), null);

        String reason = ActaCanonical.formatRejectionReasonOrNull(v1);
        assertTrue(reason != null && reason.startsWith("ACTA_FORMAT_UNSUPPORTED"), String.valueOf(reason));
        assertTrue(reason.contains("declares no format version"), reason);

        ActaOfflineVerifier.Outcome outcome = ActaOfflineVerifier.verify(v1, keyPair.getPublic().getEncoded());
        assertFalse(outcome.overallPass());
        assertTrue(outcome.hashIntegrityDetail().contains("ACTA_FORMAT_UNSUPPORTED"), outcome.hashIntegrityDetail());
        assertTrue(outcome.signatureDetail().contains("signature not checked"), outcome.signatureDetail());
    }

    @Test
    void aV2Acta_isRefusedByName_andTheReasonNamesTheEncodingDefect() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaRecord v2 = withDeclaredFormat(freshActa(keyPair), "agent-notary-acta/v2");

        String reason = ActaCanonical.formatRejectionReasonOrNull(v2);
        assertTrue(reason != null && reason.startsWith("ACTA_FORMAT_UNSUPPORTED"), String.valueOf(reason));
        assertTrue(reason.contains("agent-notary-acta/v2"), reason);
        assertTrue(reason.contains("NOT UNIQUELY DECODABLE"),
                "the refusal must say WHY a v2 signature is not trusted, not just that it is old: " + reason);

        ActaOfflineVerifier.Outcome outcome = ActaOfflineVerifier.verify(v2, keyPair.getPublic().getEncoded());
        assertFalse(outcome.overallPass());
        assertTrue(outcome.recomputedVerdicts().isEmpty(),
                "a refused format must not be re-hashed into verdicts that look evaluated");
    }

    @Test
    void anUnknownFutureVersion_isRefused() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaRecord v9 = withDeclaredFormat(freshActa(keyPair), "agent-notary-acta/v9");

        String reason = ActaCanonical.formatRejectionReasonOrNull(v9);
        assertTrue(reason != null && reason.contains("agent-notary-acta/v9"), String.valueOf(reason));
        assertFalse(ActaOfflineVerifier.verify(v9, keyPair.getPublic().getEncoded()).overallPass());
    }
}
