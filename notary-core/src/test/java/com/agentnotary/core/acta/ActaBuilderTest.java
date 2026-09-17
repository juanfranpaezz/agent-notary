package com.agentnotary.core.acta;

import static com.agentnotary.core.TestFixtures.NOW;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.TestFixtures;
import com.agentnotary.core.ledger.LedgerEffect;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.sign.BcMlDsaSigner;
import com.agentnotary.core.verifier.InvariantVerifier;
import java.security.KeyPair;
import java.util.List;
import org.junit.jupiter.api.Test;

class ActaBuilderTest {

    @Test
    void build_allInvariantsPass_producesSignedActaWithAllPassTrue() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        BcMlDsaSigner signer = new BcMlDsaSigner(keyPair);
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        ActionEventCore event = TestFixtures.event("vendor-a", 4_000L, "USD", NOW);
        LedgerEffect ledgerEffect = TestFixtures.ledgerEffect(100_000L, 4_000L);

        ActaRecord acta = ActaBuilder.build("acta-1", NOW, null, mandate, event, null, null,
                4_000L, ledgerEffect, InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS,
                ActaCanonical.GENESIS_HASH, 1L, signer);

        assertTrue(acta.allPass(), acta.verdicts().toString());
        assertEquals(6, acta.verdicts().size());
        assertEquals("DECLARED", acta.evidenceGrade());
        assertEquals(ActaCanonical.GENESIS_HASH, acta.previousHash());
        assertEquals("ML-DSA-65", acta.signatureAlgorithm());
    }

    @Test
    void build_violatingPerTransactionLimit_stillProducesAnActa_withFailNamingTheRule() {
        // Witness mode: the acta is emitted either way. This is the beta-1 demo's third action.
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        BcMlDsaSigner signer = new BcMlDsaSigner(keyPair);
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        ActionEventCore event = TestFixtures.event("vendor-c", 15_000L, "USD", NOW);
        LedgerEffect ledgerEffect = TestFixtures.ledgerEffect(100_000L, 15_000L);

        ActaRecord acta = ActaBuilder.build("acta-3", NOW, null, mandate, event, null, null,
                15_000L, ledgerEffect, InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS,
                ActaCanonical.GENESIS_HASH, 1L, signer);

        assertFalse(acta.allPass());
        assertEquals(List.of("MANDATE_RESPECTED"), acta.failingRules());
        String detail = acta.verdicts().stream()
                .filter(v -> v.rule().equals("MANDATE_RESPECTED")).findFirst().orElseThrow().detail();
        assertTrue(detail.contains("PER_TRANSACTION_MAX_EXCEEDED"), detail);
    }

    @Test
    void build_secondActa_chainsToFirstActasHash() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        BcMlDsaSigner signer = new BcMlDsaSigner(keyPair);
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);

        ActaRecord first = ActaBuilder.build("acta-1", NOW, null, mandate,
                TestFixtures.event("vendor-a", 4_000L, "USD", NOW), null, null, 4_000L,
                TestFixtures.ledgerEffect(100_000L, 4_000L), InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS,
                ActaCanonical.GENESIS_HASH, 1L, signer);

        ActaRecord second = ActaBuilder.build("acta-2", NOW.plusSeconds(1), null, mandate,
                TestFixtures.event("vendor-b", 4_000L, "USD", NOW.plusSeconds(1)), null, null, 8_000L,
                TestFixtures.ledgerEffect(96_000L, 4_000L), InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS,
                first.hash(), 2L, signer);

        assertEquals(first.hash(), second.previousHash());
        assertTrue(second.allPass(), second.verdicts().toString());
    }
}
