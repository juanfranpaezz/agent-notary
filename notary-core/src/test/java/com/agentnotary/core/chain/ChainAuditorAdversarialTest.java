package com.agentnotary.core.chain;

import static com.agentnotary.core.TestFixtures.NOW;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.TestFixtures;
import com.agentnotary.core.acta.ActaBuilder;
import com.agentnotary.core.acta.ActaCanonical;
import com.agentnotary.core.acta.ActaJson;
import com.agentnotary.core.acta.ActaRecord;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.sign.BcMlDsaSigner;
import com.agentnotary.core.verifier.InvariantVerifier;
import java.security.KeyPair;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * PERMANENT REGRESSION TESTS for the "ChainAuditor" row of the independent verification of 2026-09-17.
 * Measured at commit {@code bc953dd}: a stored record whose FACTS had been rewritten, but whose declared
 * {@code coreHash} was left as-is, audited as {@code intact=true, brokenAtSeq=null} - because
 * {@code audit} recomputed only {@code sealedHash(previousHash, r.coreHash(), verdicts)} and never
 * recomputed {@code canonicalFacts}, and never looked at the signature at all. Harmless while the store
 * is in-memory; a live hole the moment Phase 1 persists to Postgres.
 */
class ChainAuditorAdversarialTest {

    private static List<ActaRecord> buildTwoChainedActas(KeyPair keyPair) {
        BcMlDsaSigner signer = new BcMlDsaSigner(keyPair);
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        long skew = InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS;
        ActaRecord a1 = ActaBuilder.build("acta-1", NOW, null, mandate,
                TestFixtures.event("vendor-a", 4_000L, "USD", NOW), null, null, 4_000L,
                TestFixtures.ledgerEffect(100_000L, 4_000L), skew, ActaCanonical.GENESIS_HASH, 1L, signer);
        ActaRecord a2 = ActaBuilder.build("acta-2", NOW.plusSeconds(1), null, mandate,
                TestFixtures.event("vendor-b", 4_000L, "USD", NOW.plusSeconds(1)), null, null, 8_000L,
                TestFixtures.ledgerEffect(96_000L, 4_000L), skew, a1.hash(), 2L, signer);
        return List.of(a1, a2);
    }

    /** DOES-NOT-FIRE side: an honest, untouched chain still audits intact, with and without a key. */
    @Test
    void audit_intactChain_isIntact_withAndWithoutAKey() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        List<ActaRecord> chain = buildTwoChainedActas(keyPair);

        ChainAuditor.AuditResult withoutKey = ChainAuditor.audit(chain);
        ChainAuditor.AuditResult withKey = ChainAuditor.audit(chain, keyPair.getPublic().getEncoded());

        assertTrue(withoutKey.intact(), withoutKey.links().toString());
        assertTrue(withKey.intact(), withKey.links().toString());
        assertEquals(2, withKey.checkedCount());
        assertTrue(withKey.links().get(0).detail().contains("signature verifies"), withKey.links().get(0).detail());
    }

    /**
     * THE defect: rewrite the stored FACTS and leave the declared {@code coreHash} untouched. The tamper
     * is applied to the record's JSON, which is the shape a persisted store hands back.
     */
    @Test
    void audit_recordWithRewrittenFactsButUntouchedCoreHash_isDetected() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        List<ActaRecord> chain = buildTwoChainedActas(keyPair);

        String json = ActaJson.toJson(chain.get(1));
        String tamperedJson = json.replaceFirst("\"agentIntentHash\"\\s*:\\s*\"[^\"]*\"",
                "\"agentIntentHash\" : \"rewritten-after-the-fact\"");
        assertNotEquals(json, tamperedJson, "test setup: the facts must actually have been rewritten");
        ActaRecord tampered = ActaJson.fromJson(tamperedJson);
        assertEquals(chain.get(1).coreHash(), tampered.coreHash(),
                "test setup: the attacker leaves the DECLARED coreHash alone - that is the whole attack");

        ChainAuditor.AuditResult result = ChainAuditor.audit(List.of(chain.get(0), tampered));

        assertFalse(result.intact(), "an audit that trusts the record's own coreHash proves nothing");
        assertEquals(2L, result.brokenAtSeq());
        assertTrue(result.links().get(1).detail().contains("RECORD_FACTS_TAMPERED"),
                result.links().get(1).detail());
    }

    /** The signature leg of the same fix: a record whose signature no longer matches is caught when a
     *  public key is supplied (which is what {@code ActaStore.auditChain()} does). */
    @Test
    void audit_recordWithAForeignSignature_isDetectedWhenAKeyIsSupplied() {
        KeyPair realKeyPair = BcMlDsaSigner.generateKeyPair();
        List<ActaRecord> chain = buildTwoChainedActas(realKeyPair);

        ChainAuditor.AuditResult withTheWrongKey =
                ChainAuditor.audit(chain, BcMlDsaSigner.generateKeyPair().getPublic().getEncoded());

        assertFalse(withTheWrongKey.intact(), "a signature that does not verify must break the audit");
        assertEquals(1L, withTheWrongKey.brokenAtSeq());
        assertTrue(withTheWrongKey.links().get(0).detail().contains("SIGNATURE_INVALID"),
                withTheWrongKey.links().get(0).detail());
    }

    /** An acta in the superseded (unversioned) format is refused by name, not re-hashed silently. */
    @Test
    void audit_recordInTheSupersededFormat_isRefusedByName() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaRecord a1 = buildTwoChainedActas(keyPair).get(0);
        String oldShaped = ActaJson.toJson(a1).replaceFirst("\\s*\"actaFormatVersion\"\\s*:\\s*\"[^\"]*\",", "");

        ChainAuditor.AuditResult result = ChainAuditor.audit(List.of(ActaJson.fromJson(oldShaped)));

        assertFalse(result.intact());
        assertTrue(result.links().get(0).detail().contains("ACTA_FORMAT_UNSUPPORTED"),
                result.links().get(0).detail());
    }
}
