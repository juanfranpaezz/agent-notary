package com.agentnotary.app.acta;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.app.ingest.ActionEventRequest;
import com.agentnotary.app.ingest.IngestRefusedException;
import com.agentnotary.app.keys.NotaryKeyManager;
import com.agentnotary.core.acta.ActaRecord;
import com.agentnotary.core.ledger.LedgerBook;
import com.agentnotary.core.mandate.MandateRegistry;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * OPEN-LIST ITEM R4 of the 2026-09-19 independent verification (an out-of-scope observation of that
 * session, pre-existing since beta-1): a {@code null mandateId} reached
 * {@code MandateRegistry.findVersion(null)}, which threw a {@code NullPointerException} and surfaced as
 * HTTP 500 - the notary telling an integrator it is broken when the integrator sent a bad request.
 * {@code requirePresent} already covered currency, counterparty and actionType but not the mandate id,
 * and the lookup happened BEFORE any of those checks ran.
 *
 * <p>Fires BOTH ways: a mandate id that is present but UNKNOWN is not a malformed request and is still
 * witnessed as an acta that FAILS by name, so the presence check does not swallow the unknown-mandate
 * branch.
 */
class NullMandateIdRefusalTest {

    private static ActaStore newStore(Path keyDir) {
        System.setProperty(NotaryKeyManager.ENV_VAR, keyDir.toString());
        return new ActaStore(new MandateRegistry(), new LedgerBook(), new NotaryKeyManager(), "PT24H");
    }

    private static ActionEventRequest action(String mandateId) {
        return new ActionEventRequest(mandateId, 1, "pay", "vendor-a", 3_000L, "USD",
                "rail-ref", "intent-hash", null, null, null, null, null);
    }

    /** RED at 222bd82: a NullPointerException from the registry lookup, i.e. HTTP 500. */
    @Test
    void aNullMandateId_isRefused400ByName_notA500(@TempDir Path keyDir) {
        ActaStore store = newStore(keyDir);

        IngestRefusedException refusal =
                assertThrows(IngestRefusedException.class, () -> store.ingest(action(null)));

        assertEquals("INGEST_FIELD_MISSING", refusal.code(), refusal.getMessage());
        assertEquals(400, refusal.httpStatus());
        assertTrue(refusal.getMessage().contains("mandateId"), refusal.getMessage());
        assertEquals(0, store.all().size(), "nothing witnessed");
    }

    /** A blank mandate id is the same class of mistake and gets the same named refusal. */
    @Test
    void aBlankMandateId_isRefusedTheSameWay(@TempDir Path keyDir) {
        ActaStore store = newStore(keyDir);

        IngestRefusedException refusal =
                assertThrows(IngestRefusedException.class, () -> store.ingest(action("   ")));

        assertEquals("INGEST_FIELD_MISSING", refusal.code(), refusal.getMessage());
    }

    /** DOES-NOT-FIRE side: an UNKNOWN but present mandate id is still witnessed and FAILS by name. */
    @Test
    void anUnknownButPresentMandateId_isStillWitnessed(@TempDir Path keyDir) {
        ActaStore store = newStore(keyDir);

        ActaRecord acta = store.ingest(action("mandate-does-not-exist"));

        assertNotNull(acta.actaId());
        assertEquals(1, store.all().size());
        assertTrue(acta.verdicts().stream().anyMatch(v -> !v.pass()),
                "an action citing a mandate that does not exist must be witnessed as a FAILURE");
    }
}
