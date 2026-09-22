package com.agentnotary.app.acta;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.app.ingest.ActionEventRequest;
import com.agentnotary.app.ingest.IngestRefusedException;
import com.agentnotary.app.keys.NotaryKeyManager;
import com.agentnotary.core.acta.ActaRecord;
import com.agentnotary.core.ledger.LedgerBook;
import com.agentnotary.core.mandate.MandateRegistry;
import com.agentnotary.core.model.Mandate;
import com.agentnotary.core.model.MandateRequest;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * PERMANENT REGRESSION TESTS for findings N4 and N5 of the 2026-09-17 21:45 fresh-context verification -
 * the two {@code clientActionRef} regressions introduced with the v3 idempotency feature, both measured
 * through the live ingest path:
 *
 * <ul>
 *   <li><b>N4 / attack V13 - silent drop on DIFFERENT content.</b> Same principal, same ref,
 *       {@code vendor-ATTACK}/9,999 after {@code vendor-idem}/3,000: HTTP 201 returning the FIRST acta.
 *       The second, genuinely different action was never witnessed - no ledger move, no acta, no error.
 *       Now refused by name ({@code CLIENT_ACTION_REF_REUSED}, answered 409 - see
 *       {@code IngestRefusalHttpStatusTest}).</li>
 *   <li><b>N5 / attack V14 - two mandates and two spellings collapsed.</b> The key was
 *       {@code normalizeId(principal) | normalizeId(ref)}: one principal's {@code invoice-1} under its
 *       second mandate returned the first mandate's acta, and {@code INVOICE-1} collapsed onto
 *       {@code invoice-1}. The mandate id is now in the key and the ref is compared as opaque bytes.</li>
 * </ul>
 *
 * <p>Each guard is fired BOTH ways here. The pre-existing idempotency tests
 * ({@code ActaStoreBeta2HardeningTest}, {@code LateRailPromotionCharacterizationTest}) are untouched and
 * still pin the happy path.
 */
class ClientActionRefContentAndScopeTest {

    private static final Instant WIDE_FROM = Instant.parse("2026-01-01T00:00:00Z");
    private static final Instant WIDE_UNTIL = Instant.parse("2027-01-01T00:00:00Z");

    private static ActaStore newStore(Path keyDir, MandateRegistry registry, LedgerBook ledger) {
        System.setProperty(NotaryKeyManager.ENV_VAR, keyDir.toString());
        return new ActaStore(registry, ledger, new NotaryKeyManager(), "PT24H");
    }

    private static MandateRequest mandate(String principalId) {
        return new MandateRequest(principalId, "agent-007", WIDE_FROM, WIDE_UNTIL, 10_000_000L, 100_000_000L,
                Set.of("USD"), Set.of(), Set.of(), null, 1_000_000_000L);
    }

    /** {@code validFrom = null} means "effective at the amendment instant", the only non-backdated form. */
    private static MandateRequest amendment(String principalId) {
        return new MandateRequest(principalId, "agent-007", null, WIDE_UNTIL, 10_000_000L, 100_000_000L,
                Set.of("USD"), Set.of(), Set.of(), null, 1_000_000_000L);
    }

    private static ActionEventRequest action(Mandate m, String counterparty, long amountMinor, String ref) {
        return new ActionEventRequest(m.mandateId(), m.version(), "pay", counterparty, amountMinor, "USD",
                "rail-ref", "intent-hash", null, null, null, null, ref);
    }

    // ---- N4: same ref, DIFFERENT content ----

    @Test
    void sameRefWithDifferentContent_isRefusedByName_andNothingMoves(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        LedgerBook ledger = new LedgerBook();
        ActaStore store = newStore(keyDir, registry, ledger);
        Mandate m = registry.register(mandate("acme-corp"));

        ActaRecord first = store.ingest(action(m, "vendor-idem", 3_000L, "idem-1"));
        long balanceAfterFirst = ledger.balanceOf("principal:acme-corp:USD");
        int postingsAfterFirst = ledger.allPostings().size();

        // FIRES: the attack of V13 - same key, a different counterparty and a different amount.
        IngestRefusedException refused = assertThrows(IngestRefusedException.class,
                () -> store.ingest(action(m, "vendor-ATTACK", 9_999L, "idem-1")));
        assertEquals("CLIENT_ACTION_REF_REUSED", refused.code(), refused.getMessage());
        assertTrue(refused.getMessage().contains(first.actaId()), "the refusal names the acta that holds the key");

        assertEquals(balanceAfterFirst, ledger.balanceOf("principal:acme-corp:USD"), "no ledger move");
        assertEquals(postingsAfterFirst, ledger.allPostings().size(), "no posting");
        assertEquals(1, store.all().size(), "no acta, no chain link");

        // The day bucket was not consumed by the refused 9,999: a NEW ref sees only the first 3,000 before it.
        ActaRecord third = store.ingest(action(m, "vendor-c", 1_000L, "idem-2"));
        assertEquals(3_000L + 1_000L, third.cumulativeDayTotalMinorIncludingThis(),
                "the refused action must not have consumed the per-day cadence bucket");
    }

    /** Only ONE field differing is enough - here the amount, everything else identical. */
    @Test
    void sameRefWithOnlyTheAmountDifferent_isRefused(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry, new LedgerBook());
        Mandate m = registry.register(mandate("acme-corp"));

        store.ingest(action(m, "vendor-a", 3_000L, "idem-1"));
        IngestRefusedException refused = assertThrows(IngestRefusedException.class,
                () -> store.ingest(action(m, "vendor-a", 3_001L, "idem-1")));
        assertEquals("CLIENT_ACTION_REF_REUSED", refused.code());
        assertEquals(1, store.all().size());
    }

    /** A retry that cites ANOTHER mandate version is a different authorisation, not a retry: refused,
     *  not silently deduplicated (the version is in the content check, not in the key). */
    @Test
    void sameRefCitingAnotherMandateVersion_isRefused(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry, new LedgerBook());
        Mandate v1 = registry.register(mandate("acme-corp"));

        store.ingest(action(v1, "vendor-a", 3_000L, "idem-1"));
        Mandate v2 = registry.amend(v1.mandateId(), amendment("acme-corp"));
        assertEquals(2, v2.version(), "test setup: the amendment must have produced version 2");

        IngestRefusedException refused = assertThrows(IngestRefusedException.class,
                () -> store.ingest(action(v2, "vendor-a", 3_000L, "idem-1")));
        assertEquals("CLIENT_ACTION_REF_REUSED", refused.code());
        assertEquals(1, store.all().size());
    }

    // ---- N4, DOES NOT FIRE ----

    @Test
    void aByteIdenticalRetry_stillReturnsTheOriginalActa(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        LedgerBook ledger = new LedgerBook();
        ActaStore store = newStore(keyDir, registry, ledger);
        Mandate m = registry.register(mandate("acme-corp"));
        ActionEventRequest request = action(m, "vendor-idem", 3_000L, "idem-1");

        ActaRecord first = store.ingest(request);
        long balanceAfterFirst = ledger.balanceOf("principal:acme-corp:USD");
        ActaRecord retry = store.ingest(request);

        assertSame(first, retry, "a retry returns the ORIGINAL record");
        assertEquals(balanceAfterFirst, ledger.balanceOf("principal:acme-corp:USD"));
        assertEquals(1, store.all().size());
    }

    /**
     * <b>DECISION REVERSED 2026-09-20 (open-list item R1 of the 2026-09-19 verification) - READ THIS.</b>
     * This test used to PIN the opposite decision: a retry that only ADDS evidence returned the
     * original acta and the evidence was discarded. The independent verifier measured what that
     * costs (its rows 46 and 53): a client that obtains the human approval after a FAILING attempt
     * and resubmits gets 201 and the same failing acta back, its approval absorbed, with no code and
     * no error - "the worst residual". The evidence inputs are CONTENTS of the record under
     * ACTA-SPEC section 3, so the request is now REFUSED by name instead of being answered with
     * someone else's bytes. The action's identity fields are still the only thing
     * {@code actionFingerprint} compares; the evidence is compared separately, which is what makes
     * the refusal specific.
     */
    @Test
    void aRetryThatOnlyAddsRailEvidence_isRefusedByName_insteadOfSilentlyDroppingIt(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry, new LedgerBook());
        Mandate m = registry.register(mandate("acme-corp"));

        ActaRecord declared = store.ingest(action(m, "vendor-a", 3_000L, "idem-1"));

        com.agentnotary.app.ingest.IngestRefusedException refusal = org.junit.jupiter.api.Assertions
                .assertThrows(com.agentnotary.app.ingest.IngestRefusedException.class,
                        () -> store.ingest(new ActionEventRequest(m.mandateId(), m.version(), "pay",
                                "vendor-a", 3_000L, "USD", "rail-ref", "intent-hash", null, Instant.now(),
                                new ActionEventRequest.RailConfirmationRequest("rail-tx-1", 3_000L, "USD",
                                        "vendor-a"), null, "idem-1")));

        assertEquals("CLIENT_ACTION_REF_EVIDENCE_DIFFERS", refusal.code(), refusal.getMessage());
        assertEquals("DECLARED", declared.evidenceGrade(),
                "KNOWN LIMIT, UNCHANGED: late evidence still does not raise the grade of a sealed acta");
        assertEquals(1, store.all().size());
    }

    // ---- N5: the key is (principal, MANDATE, raw ref) ----

    @Test
    void onePrincipalTwoMandates_mayEachUseTheSameRef_andEachStillDedupsWithinItsMandate(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry, new LedgerBook());
        Mandate m1 = registry.register(mandate("acme-corp"));
        Mandate m2 = registry.register(mandate("acme-corp"));
        assertNotEquals(m1.mandateId(), m2.mandateId(), "test setup: two distinct mandates for one principal");

        ActaRecord underM1 = store.ingest(action(m1, "vendor-a", 3_000L, "invoice-1"));
        // FIRES (was the V14 silent drop): the SECOND mandate's invoice-1 is a second, witnessed action.
        ActaRecord underM2 = store.ingest(action(m2, "vendor-a", 3_000L, "invoice-1"));

        assertNotEquals(underM1.actaId(), underM2.actaId());
        assertEquals(m1.mandateId(), underM1.mandateSnapshot().mandateId());
        assertEquals(m2.mandateId(), underM2.mandateSnapshot().mandateId(),
                "the second acta must cite ITS mandate, not the first one's");
        assertEquals(2, store.all().size());

        // DOES NOT FIRE: within each mandate the ref still dedups.
        assertSame(underM1, store.ingest(action(m1, "vendor-a", 3_000L, "invoice-1")));
        assertSame(underM2, store.ingest(action(m2, "vendor-a", 3_000L, "invoice-1")));
        assertEquals(2, store.all().size());
    }

    @Test
    void theRefIsOpaque_INVOICE1_and_invoice1_areTwoActions(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry, new LedgerBook());
        Mandate m = registry.register(mandate("acme-corp"));

        ActaRecord lower = store.ingest(action(m, "vendor-a", 3_000L, "invoice-1"));
        // FIRES (was the V14 case-fold collapse): a case-distinct key is a distinct key.
        ActaRecord upper = store.ingest(action(m, "vendor-a", 3_000L, "INVOICE-1"));

        assertNotEquals(lower.actaId(), upper.actaId());
        assertEquals("invoice-1", lower.clientActionRefOrNull());
        assertEquals("INVOICE-1", upper.clientActionRefOrNull());
        assertEquals(2, store.all().size());

        // DOES NOT FIRE: the exact same bytes still dedup.
        assertSame(upper, store.ingest(action(m, "vendor-a", 3_000L, "INVOICE-1")));
        assertEquals(2, store.all().size());
    }

    /**
     * Two principals may still each use {@code invoice-1} (the pre-existing guarantee, re-pinned
     * after the key change).
     *
     * <p><b>UPDATED 2026-09-20 (open-list item R2) - READ THIS.</b> The three unit assertions below
     * used to call a THREE-argument key helper, and one of them asserted that the PRINCIPAL half of
     * the key was normalised. R2 removes the principal from the key entirely: it came from the
     * mandate lookup, and a lookup that MISSES (an unknown mandate version) made it fall back to
     * {@code UNKNOWN_PRINCIPAL} and fork the key, which let a second acta be witnessed under a
     * reference already in use. The ingest-level guarantee this test exists for is UNCHANGED and
     * still asserted above the unit lines: two principals hold different mandate ids, so scoping by
     * mandate id alone keeps them independent.
     */
    @Test
    void twoPrincipals_stillIndependent_andTheKeyIsScopedByMandateAndRefOnly(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry, new LedgerBook());
        Mandate a = registry.register(mandate("acme-corp"));
        Mandate b = registry.register(mandate("beta-corp"));

        ActaRecord first = store.ingest(action(a, "vendor-a", 3_000L, "invoice-1"));
        ActaRecord second = store.ingest(action(b, "vendor-a", 3_000L, "invoice-1"));
        assertNotEquals(first.actaId(), second.actaId());
        assertEquals(2, store.all().size());

        assertEquals(ActaStore.clientActionRefKey("mandate-1", "x"),
                ActaStore.clientActionRefKey("mandate-1", "x"), "same inputs, same key");
        assertNotEquals(ActaStore.clientActionRefKey("mandate-1", "x"),
                ActaStore.clientActionRefKey("mandate-2", "x"), "mandate id is in the key");
        assertNotEquals(ActaStore.clientActionRefKey("mandate-1", "x"),
                ActaStore.clientActionRefKey("mandate-1", "X"), "the ref is NOT case-folded");
    }

    /** The content fingerprint, fired both ways at unit level: identical requests agree, an amount change
     *  disagrees, and an added rail confirmation does NOT change it (the pinned decision). */
    @Test
    void actionFingerprint_firesBothWays() {
        ActionEventRequest base = new ActionEventRequest("mandate-1", 1, "pay", "vendor-a", 3_000L, "USD",
                "rail-ref", "intent-hash", null, null, null, null, "idem-1");
        ActionEventRequest same = new ActionEventRequest("mandate-1", 1, "pay", "vendor-a", 3_000L, "USD",
                "rail-ref", "intent-hash", null, null, null, null, "idem-1");
        ActionEventRequest otherAmount = new ActionEventRequest("mandate-1", 1, "pay", "vendor-a", 3_001L, "USD",
                "rail-ref", "intent-hash", null, null, null, null, "idem-1");
        ActionEventRequest withEvidence = new ActionEventRequest("mandate-1", 1, "pay", "vendor-a", 3_000L, "USD",
                "rail-ref", "intent-hash", null, Instant.now(),
                new ActionEventRequest.RailConfirmationRequest("rail-tx-1", 3_000L, "USD", "vendor-a"), null, "idem-1");

        assertEquals(ActaStore.actionFingerprint(base), ActaStore.actionFingerprint(same));
        assertNotEquals(ActaStore.actionFingerprint(base), ActaStore.actionFingerprint(otherAmount));
        assertEquals(ActaStore.actionFingerprint(base), ActaStore.actionFingerprint(withEvidence),
                "evidence attachments are not part of the action's identity");
    }
}
