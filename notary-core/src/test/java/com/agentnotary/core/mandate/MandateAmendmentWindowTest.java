package com.agentnotary.core.mandate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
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
 * PERMANENT REGRESSION TESTS for open item O7 / attack N5: <b>{@code amend} always closed the prior
 * version at {@code amendedAt - 1 ns} but took the NEW version's {@code validFrom} from the caller.</b>
 *
 * <p>Two defects were measured at {@code 464889a}:
 * <ul>
 *   <li>a BACKDATED {@code validFrom} made the two windows OVERLAP by up to 86,399 s - two mandate
 *       versions with different limits valid at the same instant, which MANDATE-LANGUAGE-v0 section 5
 *       forbids in exactly those words ("versions never overlap in validity");</li>
 *   <li>a FORWARD-DATED {@code validFrom} left a DEAD WINDOW in which no version authorised anything and
 *       every payment failed {@code MANDATE_NOT_YET_VALID} - an availability failure, not a security one,
 *       but the kind that stops a customer's payouts at 3 a.m.</li>
 * </ul>
 *
 * <p>Both are closed by the same change: the prior version closes EXACTLY at the new version's
 * {@code validFrom}, and a {@code validFrom} earlier than the amendment instant is refused by name. The
 * 1 ns kludge is gone with them.
 */
class MandateAmendmentWindowTest {

    private static MandateRequest request(Instant validFrom, long perTxMax) {
        return new MandateRequest("acme-corp", "agent-007", validFrom,
                Instant.parse("2027-01-01T00:00:00Z"), perTxMax, 25_000L, Set.of("USD"), Set.of(), Set.of(),
                null, 100_000L);
    }

    private static Verdict evaluate(Mandate version, Instant at) {
        ActionEventCore action = new ActionEventCore("pay", "vendor-a", 1_000L, "USD", null, "intent", at);
        return InvariantVerifier.mandateRespected(version.snapshot(), action, 1_000L, at,
                InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS);
    }

    // ---- the refusal (what makes the rest possible) ----

    @Test
    void aBackdatedAmendment_isRefusedByName_N5() {
        MandateRegistry registry = new MandateRegistry();
        Mandate v1 = registry.register(request(null, 10_000L));

        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> registry.amend(v1.mandateId(), request(Instant.parse("2026-01-01T00:00:00Z"), 20_000L)));

        assertTrue(e.getMessage().startsWith("MANDATE_AMENDMENT_BACKDATED"), e.getMessage());
        assertTrue(e.getMessage().contains("validFrom = null"),
                "the refusal must tell the caller how to say 'effective now': " + e.getMessage());

        // And the registry is UNCHANGED: a refused amendment must not half-apply.
        assertEquals(1, registry.allVersions(v1.mandateId()).size());
        assertEquals(v1.validUntil(), registry.findVersion(v1.mandateId(), 1).orElseThrow().validUntil(),
                "a refused amendment must not have closed the prior version");
    }

    // ---- no overlap ----

    /** v1 is registered as effective TWO HOURS AGO. That is allowed and ordinary - only an AMENDMENT is
     *  forbidden from being backdated - and it is needed here so v1 has a window wide enough to probe on
     *  both sides of the boundary. Registering v1 as "effective now" would leave it valid for microseconds
     *  and the probe would be measuring the fixture, not the rule. */
    private static MandateRequest twoHoursOldRegistration(long perTxMax) {
        return request(Instant.now().minusSeconds(7200), perTxMax);
    }

    @Test
    void theTwoWindowsMeetExactly_withNoOverlapAndNoGap() {
        MandateRegistry registry = new MandateRegistry();
        Mandate v1 = registry.register(twoHoursOldRegistration(10_000L));
        Mandate v2 = registry.amend(v1.mandateId(), request(null, 20_000L));
        Mandate closedV1 = registry.findVersion(v1.mandateId(), 1).orElseThrow();

        assertEquals(v2.validFrom(), closedV1.validUntil(),
                "MANDATE-LANGUAGE section 5: the old version's validUntil IS the new version's validFrom");

        // No instant is authorised by both, and none by neither, at the boundary.
        Instant boundary = v2.validFrom();
        assertFalse(evaluate(closedV1, boundary).pass(),
                "at the boundary the OLD version must be closed (exclusive upper edge)");
        assertTrue(evaluate(v2, boundary).pass(), "at the boundary the NEW version must already authorise");

        Instant justBefore = boundary.minusSeconds(1);
        assertTrue(evaluate(closedV1, justBefore).pass(), "one second earlier the old version still authorises");
        assertFalse(evaluate(v2, justBefore).pass(), "one second earlier the new version is not yet valid");
    }

    /** No DEAD WINDOW: at every instant from the amendment onward, exactly one version authorises. */
    @Test
    void thereIsNoInstantAtWhichNoVersionAuthorises() {
        MandateRegistry registry = new MandateRegistry();
        Mandate v1 = registry.register(twoHoursOldRegistration(10_000L));
        Mandate v2 = registry.amend(v1.mandateId(), request(null, 20_000L));
        Mandate closedV1 = registry.findVersion(v1.mandateId(), 1).orElseThrow();

        Instant amendedAt = v2.createdAt();
        for (long offsetSeconds : new long[] {-3600, -60, -1, 0, 1, 60, 3600}) {
            Instant at = amendedAt.plusSeconds(offsetSeconds);
            boolean oldAuthorises = evaluate(closedV1, at).pass();
            boolean newAuthorises = evaluate(v2, at).pass();
            assertTrue(oldAuthorises ^ newAuthorises,
                    "at " + at + " exactly one version must authorise, got old=" + oldAuthorises
                            + " new=" + newAuthorises);
        }
    }

    /** A FORWARD-dated amendment is allowed (scheduling a change is legitimate) and still leaves no gap:
     *  the old version simply stays open until the new one opens. */
    @Test
    void aForwardDatedAmendment_isAllowed_andLeavesNoDeadWindow() {
        MandateRegistry registry = new MandateRegistry();
        Mandate v1 = registry.register(request(null, 10_000L));
        Instant tomorrow = Instant.now().plusSeconds(86_400);
        Mandate v2 = registry.amend(v1.mandateId(), request(tomorrow, 20_000L));
        Mandate closedV1 = registry.findVersion(v1.mandateId(), 1).orElseThrow();

        assertEquals(tomorrow, v2.validFrom());
        assertEquals(tomorrow, closedV1.validUntil(), "the old version stays open UNTIL the new one opens");

        Instant inTwelveHours = Instant.now().plusSeconds(43_200);
        assertTrue(evaluate(closedV1, inTwelveHours).pass(),
                "inside the scheduling window the OLD version must still authorise - this is the dead "
                        + "window that used to swallow every payment");
        assertFalse(evaluate(v2, inTwelveHours).pass());
    }

    /** {@code amend} only ever TIGHTENS: a new validFrom later than the old validUntil must not extend it. */
    @Test
    void amendNeverLoosensThePriorVersionsValidUntil() {
        MandateRegistry registry = new MandateRegistry();
        Instant soon = Instant.now().plusSeconds(60);
        MandateRequest shortLived = new MandateRequest("acme-corp", "agent-007", null, soon, 10_000L,
                25_000L, Set.of("USD"), Set.of(), Set.of(), null, 100_000L);
        Mandate v1 = registry.register(shortLived);

        registry.amend(v1.mandateId(), request(Instant.now().plusSeconds(86_400), 20_000L));
        Mandate closedV1 = registry.findVersion(v1.mandateId(), 1).orElseThrow();

        assertEquals(soon, closedV1.validUntil(),
                "the prior version's own, earlier validUntil must be left exactly as it was");
    }

    /** The 1 ns kludge is gone: the close instant is a real amendment instant, not one nanosecond before. */
    @Test
    void thePriorVersionClosesAtTheAmendmentInstant_notOneNanosecondBefore() {
        MandateRegistry registry = new MandateRegistry();
        Mandate v1 = registry.register(request(null, 10_000L));
        Instant beforeAmend = Instant.now();
        Mandate v2 = registry.amend(v1.mandateId(), request(null, 20_000L));
        Mandate closedV1 = registry.findVersion(v1.mandateId(), 1).orElseThrow();

        assertEquals(v2.createdAt(), closedV1.validUntil());
        assertFalse(closedV1.validUntil().isBefore(beforeAmend),
                "no backdating at all, not even by a nanosecond");
    }
}
