package com.agentnotary.core.mandate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.Mandate;
import com.agentnotary.core.model.MandateRequest;
import com.agentnotary.core.verifier.InvariantVerifier;
import com.agentnotary.core.verifier.Verdict;
import java.time.Instant;
import java.util.NoSuchElementException;
import java.util.Set;
import org.junit.jupiter.api.Test;

class MandateRegistryTest {

    /**
     * FIXTURE CHANGED 2026-09-17 20:25 (open item O7). This is a FIXTURE change, not an assertion change:
     * {@code validFrom} moved from the hard-coded past instant {@code 2026-09-01T00:00:00Z} to
     * {@code null}, which means "effective at the instant this request is processed".
     *
     * <p>Why it had to move: {@code amend} now closes the superseded version at the NEW version's
     * {@code validFrom} and REFUSES a {@code validFrom} earlier than the amendment instant. A hard-coded
     * past {@code validFrom} IS the backdated amendment that produced the measured 86,399 s window
     * overlap (attack N5), so every {@code amend} in this file would now - correctly - throw
     * {@code MANDATE_AMENDMENT_BACKDATED}. No assertion below was weakened; one was RESTORED to its
     * original, stricter form (see {@code amend_createsLinkedVersion2_andClosesVersion1}).
     */
    private static MandateRequest request(long perTxMax) {
        return new MandateRequest("acme-corp", "agent-007", null,
                Instant.parse("2026-12-31T23:59:59Z"), perTxMax, 25_000L, Set.of("USD"), Set.of(),
                Set.of("blocked-vendor"), null, 100_000L);
    }

    @Test
    void register_createsVersion1() {
        MandateRegistry registry = new MandateRegistry();
        Mandate m = registry.register(request(10_000L));
        assertEquals(1, m.version());
        assertNull(m.previousVersion());
        assertEquals(10_000L, m.perTransactionMaxMinor());
    }

    /**
     * FIXED 2026-09-15 (adversarial review, defect MR-3): {@code amend()} now CLOSES v1 by tightening
     * its {@code validUntil} to the amendment instant. The OLD assertion here ("amending must not
     * mutate the prior version" / {@code assertEquals(10_000L, ..., "leaves version 1 untouched")`) was
     * WRONG per the review and is REPLACED: v1's {@code perTransactionMaxMinor} (and every OTHER field
     * except {@code validUntil}) still never changes, but {@code validUntil} now DOES, deliberately.
     */
    @Test
    void amend_createsLinkedVersion2_andClosesVersion1() {
        MandateRegistry registry = new MandateRegistry();
        Mandate v1 = registry.register(request(10_000L));
        Instant beforeAmend = Instant.now();

        Mandate v2 = registry.amend(v1.mandateId(), request(20_000L));

        assertEquals(2, v2.version());
        assertEquals(1, v2.previousVersion());
        assertEquals(20_000L, v2.perTransactionMaxMinor());

        Mandate reloadedV1 = registry.findVersion(v1.mandateId(), 1).orElseThrow();
        assertEquals(10_000L, reloadedV1.perTransactionMaxMinor(), "every OTHER field of v1 stays fixed");
        assertEquals(v1.principalId(), reloadedV1.principalId());
        assertEquals(v1.validFrom(), reloadedV1.validFrom());
        assertTrue(!reloadedV1.validUntil().isAfter(v1.validUntil()),
                "v1's validUntil must be TIGHTENED (never loosened) by amendment");
        // RESTORED 2026-09-17 20:25 to its ORIGINAL, STRICTER form (open item O7). The 2026-09-17 16:15
        // pass had widened this by 1 ns because amend() closed the prior version at
        // amendedAt.minusNanos(1) - a kludge. amend() now closes the prior version at the NEW version's
        // validFrom, which for a null-validFrom request IS the amendment instant, so the original
        // zero-tolerance assertion holds again and the widening is gone.
        assertTrue(!reloadedV1.validUntil().isBefore(beforeAmend),
                "v1's new validUntil must be at the amendment instant, not arbitrarily in the past");
        assertEquals(v2, registry.latest(v1.mandateId()).orElseThrow());
    }

    /**
     * FIXED 2026-09-15 (adversarial review, defect MR-3). RED evidence captured pre-fix:
     * {@code mvn -pl notary-core test
     * -Dtest=MandateRegistryTest#amend_actionAgainstSupersededVersionAfterAmendment_PROVES_MR3_BUG_onOpenOldVersion}
     * -> "Tests run: 1, Failures: 0" (an action against a superseded version, submitted well after the
     * amendment, wrongly passed MANDATE_RESPECTED). Now GREEN: it correctly fails MANDATE_EXPIRED.
     */
    @Test
    void amend_actionAgainstSupersededVersionAfterAmendment_fails_MR3_FIXED() {
        MandateRegistry registry = new MandateRegistry();
        Mandate v1 = registry.register(request(10_000L));
        registry.amend(v1.mandateId(), request(20_000L));
        Instant wellAfterAmendment = Instant.now().plusSeconds(3600);

        Mandate reloadedV1 = registry.findVersion(v1.mandateId(), 1).orElseThrow();
        ActionEventCore actionAgainstSupersededV1 = new ActionEventCore("pay", "vendor-a", 1_000L, "USD",
                null, "intent-hash", wellAfterAmendment);

        Verdict v = InvariantVerifier.mandateRespected(reloadedV1.snapshot(), actionAgainstSupersededV1, 1_000L);

        assertFalse(v.pass(), "a superseded, closed mandate version must not authorize actions after it was closed");
        assertTrue(v.detail().contains("MANDATE_EXPIRED"), v.detail());
    }

    @Test
    void amend_unknownMandateId_throws() {
        MandateRegistry registry = new MandateRegistry();
        assertThrows(NoSuchElementException.class, () -> registry.amend("does-not-exist", request(1_000L)));
    }

    @Test
    void findVersion_unknownVersion_isEmpty() {
        MandateRegistry registry = new MandateRegistry();
        Mandate v1 = registry.register(request(10_000L));
        assertTrue(registry.findVersion(v1.mandateId(), 99).isEmpty());
    }

    @Test
    void allVersions_returnsBothAfterAmend() {
        MandateRegistry registry = new MandateRegistry();
        Mandate v1 = registry.register(request(10_000L));
        registry.amend(v1.mandateId(), request(20_000L));
        assertEquals(2, registry.allVersions(v1.mandateId()).size());
    }
}
