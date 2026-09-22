package com.agentnotary.app.acta;

import static org.junit.jupiter.api.Assertions.assertEquals;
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
 * OPEN-LIST ITEM R1 of the 2026-09-19 independent verification (its rows 46 and 53, "the worst
 * residual"): a resubmission under an ALREADY USED {@code clientActionRef} that repeats the action
 * fields byte for byte but carries DIFFERENT EVIDENCE - a rail confirmation that has since arrived, or
 * the human approval the client obtained after the first attempt FAILED - used to return HTTP 201 with
 * the ORIGINAL acta, silently discarding the new evidence with no code and no error.
 *
 * <h2>The reading adopted, and why (ACTA-SPEC-v0.md does not pin clientActionRef at all)</h2>
 *
 * <p>Spec section 3 lists the evidence inputs - the agent's signed intent, the rail's signed
 * confirmation, the human approval if required - as CONTENTS OF THE RECORD, not as decoration attached
 * to it. Two submissions carrying different evidence therefore ask for two different records, and
 * answering the second with the first record's bytes is a wrong answer under either reading of "the
 * same action". The remaining choice is REFUSE or witness an AMENDMENT record. This build REFUSES:
 * <ol>
 *   <li>spec section 2 defines amendment for MANDATES only. There is no acta-amendment shape, no
 *       {@code supersedesActaId} field, no grade-before/after fields and no chain-audit rule for one;
 *       inventing that shape here would be a product decision taken inside an implementation;</li>
 *   <li>the chain is append-only and signed, so an amendment record is a permanent new record type that
 *       clients would immediately depend on, while a 409 is a door a later amendment feature can open
 *       without breaking any client - the smaller, reversible move;</li>
 *   <li>a refusal LOSES NOTHING: the client still holds its evidence and is told, in words, exactly
 *       which part differed and which acta already holds the reference.</li>
 * </ol>
 *
 * <p>Fires BOTH ways: a genuine byte-identical retry (same action AND same evidence) still returns the
 * original acta with no second debit, which is the property the idempotency key exists for.
 */
class EvidenceOnlyResubmissionConflictTest {

    private static final Instant WIDE_FROM = Instant.parse("2026-01-01T00:00:00Z");
    private static final Instant WIDE_UNTIL = Instant.parse("2027-01-01T00:00:00Z");
    private static final String EVIDENCE_DIFFERS = "CLIENT_ACTION_REF_EVIDENCE_DIFFERS";

    private static ActaStore newStore(Path keyDir, MandateRegistry registry, LedgerBook ledger) {
        System.setProperty(NotaryKeyManager.ENV_VAR, keyDir.toString());
        return new ActaStore(registry, ledger, new NotaryKeyManager(), "PT24H");
    }

    private static MandateRequest mandate(Long approvalThreshold) {
        return new MandateRequest("acme-corp", "agent-007", WIDE_FROM, WIDE_UNTIL, 10_000_000L, 100_000_000L,
                Set.of("USD"), Set.of(), Set.of(), approvalThreshold, 1_000_000_000L);
    }

    private static ActionEventRequest bare(Mandate m, String ref) {
        return new ActionEventRequest(m.mandateId(), m.version(), "pay", "vendor-a", 50_000L, "USD",
                "rail-ref", "intent-hash", null, null, null, null, ref);
    }

    private static ActionEventRequest withRailConfirmation(Mandate m, String ref) {
        return new ActionEventRequest(m.mandateId(), m.version(), "pay", "vendor-a", 50_000L, "USD",
                "rail-ref", "intent-hash", null, Instant.parse("2026-06-01T00:00:00Z"),
                new ActionEventRequest.RailConfirmationRequest("rail-tx-1", 50_000L, "USD", "vendor-a"), null, ref);
    }

    private static ActionEventRequest withApproval(Mandate m, String ref) {
        return new ActionEventRequest(m.mandateId(), m.version(), "pay", "vendor-a", 50_000L, "USD",
                "rail-ref", "intent-hash", null, null, null,
                new ActionEventRequest.HumanApprovalRequest("approval-1", "cfo-1",
                        Instant.parse("2026-06-01T00:00:00Z"), Instant.parse("2027-01-01T00:00:00Z"),
                        m.mandateId(), m.version(), "vendor-a", 50_000L, "USD"), ref);
    }

    /** Verifier row 46: the late rail confirmation. RED at 222bd82 (201 plus the original acta). */
    @Test
    void railConfirmationAddedOnRetry_isRefusedByName_andNothingIsDropped(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        LedgerBook ledger = new LedgerBook();
        ActaStore store = newStore(keyDir, registry, ledger);
        Mandate m = registry.register(mandate(null));

        ActaRecord first = store.ingest(bare(m, "invoice-7"));
        long balanceAfterFirst = ledger.balanceOf("principal:acme-corp:USD");

        IngestRefusedException refusal =
                assertThrows(IngestRefusedException.class, () -> store.ingest(withRailConfirmation(m, "invoice-7")));

        assertEquals(EVIDENCE_DIFFERS, refusal.code(), refusal.getMessage());
        assertEquals(409, refusal.httpStatus(), "a conflict with an already witnessed action, not a bad request");
        assertTrue(refusal.getMessage().contains(first.actaId()),
                "the refusal must name the acta that already holds this ref: " + refusal.getMessage());
        assertTrue(refusal.getMessage().contains("railConfirmation"),
                "the refusal must name WHICH evidence differs: " + refusal.getMessage());
        assertEquals(1, store.all().size(), "no second acta");
        assertEquals(balanceAfterFirst, ledger.balanceOf("principal:acme-corp:USD"), "no second debit");
        assertEquals("DECLARED", store.all().get(0).evidenceGrade(), "the original acta is untouched");
    }

    /** Verifier row 53, the most consequential shape: the approval obtained AFTER a FAIL. RED at base. */
    @Test
    void humanApprovalAddedAfterAFailingAttempt_isRefusedByName(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        LedgerBook ledger = new LedgerBook();
        ActaStore store = newStore(keyDir, registry, ledger);
        Mandate m = registry.register(mandate(10_000L));

        ActaRecord failing = store.ingest(bare(m, "appr-1"));
        assertTrue(failing.verdicts().stream().anyMatch(v -> !v.pass()),
                "test setup: 50,000 over a 10,000 approval threshold with no approval must FAIL");

        IngestRefusedException refusal =
                assertThrows(IngestRefusedException.class, () -> store.ingest(withApproval(m, "appr-1")));

        assertEquals(EVIDENCE_DIFFERS, refusal.code(), refusal.getMessage());
        assertTrue(refusal.getMessage().contains("humanApproval"), refusal.getMessage());
        assertEquals(1, store.all().size());
    }

    /** DOES-NOT-FIRE side: a genuine retry - same action AND same evidence - is still deduplicated. */
    @Test
    void byteIdenticalRetryIncludingTheEvidence_stillReturnsTheOriginalActa(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        LedgerBook ledger = new LedgerBook();
        ActaStore store = newStore(keyDir, registry, ledger);
        Mandate m = registry.register(mandate(null));

        ActaRecord first = store.ingest(withRailConfirmation(m, "invoice-8"));
        long balanceAfterFirst = ledger.balanceOf("principal:acme-corp:USD");
        ActaRecord retry = store.ingest(withRailConfirmation(m, "invoice-8"));

        assertEquals(first.actaId(), retry.actaId(), "a true retry must still be idempotent");
        assertEquals(1, store.all().size());
        assertEquals(balanceAfterFirst, ledger.balanceOf("principal:acme-corp:USD"));
    }

    /** The symmetric case: DROPPING evidence on the retry is a conflict too, for the same reason. */
    @Test
    void retryThatOmitsEvidenceItPreviouslySupplied_isAlsoAConflict(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry, new LedgerBook());
        Mandate m = registry.register(mandate(null));

        store.ingest(withRailConfirmation(m, "invoice-9"));

        IngestRefusedException refusal =
                assertThrows(IngestRefusedException.class, () -> store.ingest(bare(m, "invoice-9")));

        assertEquals(EVIDENCE_DIFFERS, refusal.code(), refusal.getMessage());
        assertEquals(1, store.all().size());
    }
}
