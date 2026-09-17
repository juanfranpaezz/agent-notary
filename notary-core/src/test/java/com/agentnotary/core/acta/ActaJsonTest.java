package com.agentnotary.core.acta;

import static com.agentnotary.core.TestFixtures.NOW;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.TestFixtures;
import com.agentnotary.core.ledger.LedgerEffect;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.sign.BcMlDsaSigner;
import com.agentnotary.core.verifier.InvariantVerifier;
import java.security.KeyPair;
import org.junit.jupiter.api.Test;

class ActaJsonTest {

    @Test
    void roundTrip_preservesFieldsAndReVerifiesIdentically() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        BcMlDsaSigner signer = new BcMlDsaSigner(keyPair);
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        ActionEventCore event = TestFixtures.event("vendor-a", 4_000L, "USD", NOW);
        LedgerEffect ledgerEffect = TestFixtures.ledgerEffect(100_000L, 4_000L);
        ActaRecord original = ActaBuilder.build("acta-1", NOW, null, mandate, event, null, null, 4_000L,
                ledgerEffect, InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS, ActaCanonical.GENESIS_HASH, 1L, signer);

        String json = ActaJson.toJson(original);
        ActaRecord reloaded = ActaJson.fromJson(json);

        assertEquals(original, reloaded);

        ActaOfflineVerifier.Outcome outcome = ActaOfflineVerifier.verify(reloaded, keyPair.getPublic().getEncoded());
        assertTrue(outcome.overallPass(), outcome.toString());
    }

    @Test
    void json_isHumanReadable_containsExpectedFieldNames() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        BcMlDsaSigner signer = new BcMlDsaSigner(keyPair);
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        ActionEventCore event = TestFixtures.event("vendor-a", 4_000L, "USD", NOW);
        LedgerEffect ledgerEffect = TestFixtures.ledgerEffect(100_000L, 4_000L);
        ActaRecord acta = ActaBuilder.build("acta-1", NOW, null, mandate, event, null, null, 4_000L,
                ledgerEffect, InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS, ActaCanonical.GENESIS_HASH, 1L, signer);

        String json = ActaJson.toJson(acta);

        assertTrue(json.contains("\"actaId\""));
        assertTrue(json.contains("\"verdicts\""));
        assertTrue(json.contains("\"signatureBase64\""));
        assertTrue(json.contains("\"notaryPublicKeyBase64\""));
        assertTrue(json.contains("MANDATE_RESPECTED"));
    }
}
