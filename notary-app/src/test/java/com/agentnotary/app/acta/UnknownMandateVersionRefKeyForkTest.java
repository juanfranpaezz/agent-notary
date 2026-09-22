package com.agentnotary.app.acta;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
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
 * OPEN-LIST ITEM R2 of the 2026-09-19 independent verification (its row 48). The
 * {@code clientActionRef} key used to be
 * {@code encodeField(normalizeId(principal)) + encodeField(mandateId) + encodeField(ref)}, and the
 * principal half came from the mandate LOOKUP. Cite a mandate VERSION that does not exist and the
 * lookup returns nothing, so the principal half fell back to the literal {@code UNKNOWN_PRINCIPAL} and
 * the key FORKED: the conflict check looked in a different slot, found nothing, and witnessed a SECOND
 * acta under a reference already in use. Measured by the verifier: 201 and two actas for one ref.
 *
 * <p>The fix is subtraction, not addition: the principal is REMOVED from the key. A mandate id is
 * globally unique in {@code MandateRegistry} (a single {@code mandate-N} sequence) and a mandate has
 * exactly one principal, so the principal half carried no scoping information at all - it only carried
 * a way to fail. Nothing derived from a lookup that can miss is left in the key.
 *
 * <p>Fires BOTH ways: an unknown mandate version under a FRESH reference is still witnessed normally
 * (an acta that FAILS by name), so the fix refuses a re-used reference without blanket-refusing unknown
 * versions.
 */
class UnknownMandateVersionRefKeyForkTest {

    private static final Instant WIDE_FROM = Instant.parse("2026-01-01T00:00:00Z");
    private static final Instant WIDE_UNTIL = Instant.parse("2027-01-01T00:00:00Z");

    private static ActaStore newStore(Path keyDir, MandateRegistry registry, LedgerBook ledger) {
        System.setProperty(NotaryKeyManager.ENV_VAR, keyDir.toString());
        return new ActaStore(registry, ledger, new NotaryKeyManager(), "PT24H");
    }

    private static MandateRequest mandate() {
        return new MandateRequest("acme-corp", "agent-007", WIDE_FROM, WIDE_UNTIL, 10_000_000L, 100_000_000L,
                Set.of("USD"), Set.of(), Set.of(), null, 1_000_000_000L);
    }

    private static ActionEventRequest action(String mandateId, int version, String ref) {
        return new ActionEventRequest(mandateId, version, "pay", "vendor-a", 3_000L, "USD",
                "rail-ref", "intent-hash", null, null, null, null, ref);
    }

    /** RED at 222bd82: a SECOND acta was emitted under the used ref (store.all().size() == 2). */
    @Test
    void anUnknownMandateVersion_cannotForkTheKeyAndWitnessASecondActaUnderAUsedRef(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry, new LedgerBook());
        Mandate m = registry.register(mandate());

        ActaRecord first = store.ingest(action(m.mandateId(), m.version(), "idem-1"));

        IngestRefusedException refusal = assertThrows(IngestRefusedException.class,
                () -> store.ingest(action(m.mandateId(), 2, "idem-1")));

        assertEquals("CLIENT_ACTION_REF_REUSED", refusal.code(), refusal.getMessage());
        assertEquals(409, refusal.httpStatus());
        assertTrue(refusal.getMessage().contains(first.actaId()), refusal.getMessage());
        assertEquals(1, store.all().size(), "one reference, one acta - the key must not fork");
    }

    /** DOES-NOT-FIRE side: an unknown version under a FRESH ref is still witnessed, and FAILS by name. */
    @Test
    void anUnknownMandateVersionUnderAFreshRef_isStillWitnessedAndFailsByName(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry, new LedgerBook());
        Mandate m = registry.register(mandate());

        ActaRecord first = store.ingest(action(m.mandateId(), m.version(), "idem-1"));
        ActaRecord unknownVersion = store.ingest(action(m.mandateId(), 2, "idem-2"));

        assertNotEquals(first.actaId(), unknownVersion.actaId());
        assertEquals(2, store.all().size());
        assertTrue(unknownVersion.verdicts().stream().anyMatch(v -> !v.pass()),
                "an action citing a version that does not exist must be witnessed as a FAILURE");
    }

    // The key function itself is fired both ways at unit level in ClientActionRefContentAndScopeTest,
    // which is where the previous (principal-bearing) key assertions lived and had to be updated.
}
