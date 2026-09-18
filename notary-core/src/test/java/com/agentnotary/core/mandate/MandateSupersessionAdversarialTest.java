package com.agentnotary.core.mandate;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.Mandate;
import com.agentnotary.core.model.MandateRequest;
import com.agentnotary.core.verifier.InvariantVerifier;
import com.agentnotary.core.verifier.Verdict;
import java.time.Instant;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * PERMANENT REGRESSION TESTS for finding B of the independent verification of 2026-09-17: "MR-3 is NOT
 * closed - a superseded mandate is still usable". The 2026-09-15 pass closed ONE of three forms; the
 * verification measured all three still exploitable at commit {@code bc953dd}:
 *
 * <ol>
 *   <li>{@code occurredAt} backdated one hour -> {@code allPass=true}, with the superseded version's
 *       looser {@code perDayMaxMinor=100000} embedded in the acta.</li>
 *   <li>{@code occurredAt} exactly equal to the amendment instant -> {@code allPass=true}, because the
 *       comparison was a strict {@code isAfter}.</li>
 *   <li>Same-clock-tick race: {@code Instant.now()} has about 1 ms effective granularity on this machine
 *       (20 tight calls returned the identical instant), so an amend and an ingest inside one tick carry
 *       the identical instant and the action passed 5 runs out of 5.</li>
 * </ol>
 *
 * <p>The pre-existing regression test only exercised {@code Instant.now().plusSeconds(3600)} - an hour in
 * the FUTURE - so it could never see any of the three.
 */
class MandateSupersessionAdversarialTest {

    /**
     * FIXTURE CHANGED 2026-09-17 20:25 (open item O7): {@code validFrom} moved from the hard-coded past
     * instant {@code 2026-01-01T00:00:00Z} to {@code null} = "effective at the instant this request is
     * processed". A FIXTURE change, not an assertion change - every assertion in this file is untouched.
     *
     * <p>This file's whole subject is that a superseded version must stop authorising. {@code amend} now
     * closes the prior version at the NEW version's {@code validFrom} and refuses a backdated one, so a
     * hard-coded 2026-01-01 {@code validFrom} is now - correctly - refused as
     * {@code MANDATE_AMENDMENT_BACKDATED}: it would have closed v1 eight months in the PAST, which is the
     * window-overlap defect (attack N5) these tests exist to keep out. Side effect on FORM 3, worth
     * naming: the same-tick race is now closed DETERMINISTICALLY rather than probabilistically, because
     * v1 closes exactly at the amendment instant and the notary's clock reading can never precede it.
     */
    private static MandateRequest request(long perTxMax, long perDayMax) {
        return new MandateRequest("acme-corp", "agent-007", null,
                Instant.parse("2027-01-01T00:00:00Z"), perTxMax, perDayMax, Set.of("USD"), Set.of(), Set.of(),
                null, 100_000L);
    }

    private static ActionEventCore actionAt(Instant occurredAt) {
        return new ActionEventCore("pay", "vendor-a", 1_000L, "USD", null, "intent-hash", occurredAt);
    }

    /**
     * FORM 1, the big one: the client simply stamps the action in the past. On beta-1 the mandate
     * validity window was compared against the CLIENT-supplied {@code occurredAt}, which is bounded only
     * by the 24 h {@code TIMESTAMP_SKEW} guard, so an hour of backdating walked straight through a
     * mandate version that had already been superseded.
     */
    @Test
    void supersededVersion_withBackdatedOccurredAt_isRefused_MR3_form1() {
        MandateRegistry registry = new MandateRegistry();
        Mandate v1 = registry.register(request(10_000L, 100_000L));
        registry.amend(v1.mandateId(), request(10_000L, 5_000L));
        Mandate supersededV1 = registry.findVersion(v1.mandateId(), 1).orElseThrow();

        Instant receivedAt = Instant.now();
        Instant anHourAgo = receivedAt.minusSeconds(3600);

        Verdict v = InvariantVerifier.mandateRespected(supersededV1.snapshot(), actionAt(anHourAgo), 1_000L,
                receivedAt, InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS);

        assertFalse(v.pass(), "backdating inside the skew window must not resurrect a superseded mandate version");
        assertTrue(v.detail().contains("MANDATE_EXPIRED"), v.detail());
    }

    /** FORM 2: the action lands exactly on the instant the superseded version was closed at. */
    @Test
    void supersededVersion_atExactlyTheCloseInstant_isRefused_MR3_form2() {
        MandateRegistry registry = new MandateRegistry();
        Mandate v1 = registry.register(request(10_000L, 100_000L));
        registry.amend(v1.mandateId(), request(10_000L, 5_000L));
        Mandate supersededV1 = registry.findVersion(v1.mandateId(), 1).orElseThrow();

        Instant exactlyAtClose = supersededV1.validUntil();

        Verdict v = InvariantVerifier.mandateRespected(supersededV1.snapshot(), actionAt(exactlyAtClose), 1_000L,
                exactlyAtClose, InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS);

        assertFalse(v.pass(), "the close instant itself must be outside the superseded version's window");
        assertTrue(v.detail().contains("MANDATE_EXPIRED"), v.detail());
    }

    /**
     * FORM 3: the same-clock-tick race, run 200 times so it is not a one-shot coincidence. On a ~1 ms
     * granularity clock a meaningful share of these iterations read the IDENTICAL instant for the
     * amendment and for the action; at bc953dd those iterations passed.
     */
    @Test
    void supersededVersion_sameClockTickAsTheAmendment_isRefused_MR3_form3() {
        int iterations = 200;
        int sameTickIterations = 0;
        for (int i = 0; i < iterations; i++) {
            MandateRegistry registry = new MandateRegistry();
            Mandate v1 = registry.register(request(10_000L, 100_000L));
            Mandate v2 = registry.amend(v1.mandateId(), request(10_000L, 5_000L));
            Mandate supersededV1 = registry.findVersion(v1.mandateId(), 1).orElseThrow();

            Instant receivedAt = Instant.now();
            if (receivedAt.equals(v2.createdAt())) {
                sameTickIterations++;
            }

            Verdict v = InvariantVerifier.mandateRespected(supersededV1.snapshot(), actionAt(receivedAt), 1_000L,
                    receivedAt, InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS);

            assertFalse(v.pass(), "iteration " + i + ": an action in the same clock tick as the amendment "
                    + "must not be authorized by the superseded version -- " + v.detail());
        }
        // Not an assertion about the platform (a finer clock is fine and would simply make this 0); it is
        // recorded so a reader can see whether the race was actually exercised on this machine.
        System.out.println("MR-3 form 3: " + sameTickIterations + " of " + iterations
                + " iterations landed in the SAME clock tick as the amendment");
    }

    /** DOES-NOT-FIRE side: the CURRENT version is completely unaffected by all three tightenings. */
    @Test
    void currentVersionAfterAnAmendment_stillAuthorizesActions() {
        MandateRegistry registry = new MandateRegistry();
        Mandate v1 = registry.register(request(10_000L, 100_000L));
        Mandate v2 = registry.amend(v1.mandateId(), request(10_000L, 5_000L));

        Instant receivedAt = Instant.now();
        Verdict v = InvariantVerifier.mandateRespected(v2.snapshot(), actionAt(receivedAt), 1_000L, receivedAt,
                InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS);

        assertTrue(v.pass(), v.detail());
    }
}
