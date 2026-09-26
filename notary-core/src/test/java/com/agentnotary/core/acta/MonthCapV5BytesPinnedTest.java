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
 * Four-controls Run 4 guard: a v5 acta carrying the N1 month-cap segment (the v5 shapes Run 3 emitted: N1
 * alone, N1 breached, and N5 plus N1) keeps EXACTLY its Run 3 bytes, so an acta a client already holds from
 * Run 3 still verifies after N6 (per-counterparty cap) is added. Uses only APIs that exist at Run 3
 * (142cc9a); the pinned values were produced by that build and this test was run green there before any
 * Run 4 main-code edit. Neither hash depends on the signature, so a fresh key per run does not matter.
 */
class MonthCapV5BytesPinnedTest {

    private static final Instant NOW = Instant.parse("2026-09-25T15:00:00Z");

    private static ActaRecord monthActa(Long windowSeconds, Long windowMax, Long windowTotal, Integer windowCount,
                                        long monthTotal) {
        MandateSnapshot snapshot = new MandateSnapshot("mandate-pin", 1, "principal-pin", 1_000_000L, 5_000_000L,
                Set.of("USD"), Set.of(), Set.of(), null, Set.of("cfo-1"), Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2027-01-01T00:00:00Z"), null, windowSeconds, windowMax, null, 1_000L,
                "America/Argentina/Buenos_Aires");
        ActionEventCore event = new ActionEventCore("pay", "seller-pin", 100L, "USD", "rail-ref", "intent", NOW);
        LedgerEffect effect = new LedgerEffect(LedgerAccountRef.principal("principal-pin", "USD"),
                LedgerAccountRef.counterparty("seller-pin", "USD"), 1_000L, 900L, 0L, 100L);
        return ActaBuilder.build("acta-pin", NOW, null, snapshot, event, null, null, 100L, effect, 86_400L,
                ActaCanonical.GENESIS_HASH, 1L, new BcMlDsaSigner(BcMlDsaSigner.generateKeyPair()), true, true,
                "a1".repeat(32), ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, null, null, windowTotal,
                windowCount, monthTotal);
    }

    @Test
    void n1OnlyV5_underCap_coreAndSealedHashUnchangedSinceRun3() {
        ActaRecord acta = monthActa(null, null, null, null, 100L);
        assertEquals("2cbd33c3a6988611f65771e906da79031cc0c7381c41bdcfe949bd7c06df0cf8/d17200937b02a2dfb9cfe88a12325cdd6ba29287c3fdd63f674c6e69fe942150", acta.coreHash() + "/" + acta.hash());
    }

    @Test
    void n1OnlyV5_capBreached_coreAndSealedHashUnchangedSinceRun3() {
        ActaRecord acta = monthActa(null, null, null, null, 1_100L);
        assertEquals("bafb6ccd5d78710ea846bc7da2451cbb110eb4ab53a867f37ba5092438391280/24ab8fb89c459600afe8f01e2168213ac3491d9cb8d7795f69225d464d80a5e5", acta.coreHash() + "/" + acta.hash());
    }

    @Test
    void n5PlusN1V5_coreAndSealedHashUnchangedSinceRun3() {
        ActaRecord acta = monthActa(3_600L, 500_000L, 100L, 1, 100L);
        assertEquals("c853fc95280f40b96ccef5e7bd2a848fcafed06747f72d98faa4baf4e029ce48/7c49cfe12fd1424d1a833339c1a3e5219f0db1c48693cc2eb8c69817437bda91", acta.coreHash() + "/" + acta.hash());
    }
}
