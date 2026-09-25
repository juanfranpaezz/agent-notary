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
 * Four-controls Run 3 guard: a v5 acta carrying the N5 rolling-window segment (the v5 shapes Run 2 emitted:
 * N5 alone, and N7 plus N5) keeps EXACTLY its Run 2 bytes, so an acta a client already holds from Run 2
 * still verifies after N1 (month cap) is added. Uses only APIs that exist at Run 2 (38cf42b); the pinned
 * values were produced by that build and this test was run green there before any Run 3 main-code edit.
 * The core hash covers the canonical facts (including the v5 tail); the sealed hash also covers the
 * verdicts digest. Neither depends on the signature, so a fresh key per run does not matter.
 */
class RollingWindowV5BytesPinnedTest {

    private static final Instant NOW = Instant.parse("2026-09-25T15:00:00Z");

    private static ActaRecord rollingActa(Boolean n7Flag, Boolean counterpartyNew, long windowTotal, int windowCount) {
        MandateSnapshot snapshot = new MandateSnapshot("mandate-pin", 1, "principal-pin", 1_000_000L, 5_000_000L,
                Set.of("USD"), Set.of(), Set.of(), 200_000L, Set.of("cfo-1"), Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2027-01-01T00:00:00Z"), n7Flag, 3_600L, 500_000L, 3);
        ActionEventCore event = new ActionEventCore("pay", "seller-pin", 100L, "USD", "rail-ref", "intent", NOW);
        LedgerEffect effect = new LedgerEffect(LedgerAccountRef.principal("principal-pin", "USD"),
                LedgerAccountRef.counterparty("seller-pin", "USD"), 1_000L, 900L, 0L, 100L);
        return ActaBuilder.build("acta-pin", NOW, null, snapshot, event, null, null, 100L, effect, 86_400L,
                ActaCanonical.GENESIS_HASH, 1L, new BcMlDsaSigner(BcMlDsaSigner.generateKeyPair()), true, true,
                "a1".repeat(32), ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, null, counterpartyNew,
                windowTotal, windowCount);
    }

    @Test
    void n5OnlyV5_underCaps_coreAndSealedHashUnchangedSinceRun2() {
        ActaRecord acta = rollingActa(null, null, 100L, 1);
        assertEquals("e56bbf82870b45af262ddff8ca1d3dca823f36b8c13c4eb710214460ea099093/d46f07b11a6f49ab77164a6662bb71748d93585cd959e91dda05f86f1526d437", acta.coreHash() + "/" + acta.hash());
    }

    @Test
    void n5OnlyV5_countCapBreached_coreAndSealedHashUnchangedSinceRun2() {
        ActaRecord acta = rollingActa(null, null, 400L, 4);
        assertEquals("7550d9e98785213ade6957cf61a6d43f368e38adc5c2db17d20ab7402ef1f751/2be43c8859065adda41dfd647b2f29e4e7623193621fbdaf911ea14a9102a814", acta.coreHash() + "/" + acta.hash());
    }

    @Test
    void n7PlusN5V5_newPayee_coreAndSealedHashUnchangedSinceRun2() {
        ActaRecord acta = rollingActa(true, true, 100L, 1);
        assertEquals("9548f5670d7098abf32c5e6794ac42c3986e3b4752dc4e6bdb6e5c0c4189c24a/5b59219f7962489d8892f9c307da5a113dcbe9952c8bee2aaa246d1b98d9f50c", acta.coreHash() + "/" + acta.hash());
    }
}
