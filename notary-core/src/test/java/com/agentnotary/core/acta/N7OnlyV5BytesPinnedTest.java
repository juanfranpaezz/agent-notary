package com.agentnotary.core.acta;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.agentnotary.core.ledger.LedgerAccountRef;
import com.agentnotary.core.ledger.LedgerEffect;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.sign.BcMlDsaSigner;
import java.time.Instant;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * Four-controls Run 2 guard: an N7-only v5 acta (the only v5 shape Run 1 emitted) keeps EXACTLY its Run 1
 * bytes, so an acta a client already holds from Run 1 still verifies. Uses only APIs that exist at Run 1
 * (fb24a53); the pinned values were produced by this build and the same test was run green at fb24a53.
 * The core hash covers the canonical facts (including the v5 tail); the sealed hash also covers the
 * verdicts digest. Neither depends on the signature, so a fresh key per run does not matter.
 */
class N7OnlyV5BytesPinnedTest {

    private static final Instant NOW = Instant.parse("2026-09-25T15:00:00Z");

    private static ActaRecord n7OnlyActa(boolean counterpartyNew) {
        MandateSnapshot snapshot = new MandateSnapshot("mandate-pin", 1, "principal-pin", 1_000_000L, 5_000_000L,
                Set.of("USD"), Set.of(), Set.of(), 200_000L, Set.of("cfo-1"), Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2027-01-01T00:00:00Z"), true);
        ActionEventCore event = new ActionEventCore("pay", "seller-pin", 100L, "USD", "rail-ref", "intent", NOW);
        LedgerEffect effect = new LedgerEffect(LedgerAccountRef.principal("principal-pin", "USD"),
                LedgerAccountRef.counterparty("seller-pin", "USD"), 1_000L, 900L, 0L, 100L);
        return ActaBuilder.build("acta-pin", NOW, null, snapshot, event, null, null, 100L, effect, 86_400L,
                ActaCanonical.GENESIS_HASH, 1L, new BcMlDsaSigner(BcMlDsaSigner.generateKeyPair()), true, true,
                "a1".repeat(32), ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, null, counterpartyNew);
    }

    @Test
    void n7OnlyV5_seenPayee_coreAndSealedHashUnchangedSinceRun1() {
        ActaRecord acta = n7OnlyActa(false);
        assertEquals("22097b47be3797c7fd692b88937e593b9d3595c2d533e09395287981cea85e05/670e2fee665eddb0fa9a903a5b30149a453ca84f2d4fad00fdeedfe65804e24c", acta.coreHash() + "/" + acta.hash());
    }

    @Test
    void n7OnlyV5_newPayee_coreAndSealedHashUnchangedSinceRun1() {
        ActaRecord acta = n7OnlyActa(true);
        assertEquals("2f7ec89e5d7670dcedf37112cd097ec329f1cac8c602206f6aa49e1ead55f703/7308888c3bbb6eccf208ad1e30da0c70a7bd9192df8a16e025349858646dea2d", acta.coreHash() + "/" + acta.hash());
    }
}
