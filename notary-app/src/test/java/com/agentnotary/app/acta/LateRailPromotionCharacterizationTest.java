package com.agentnotary.app.acta;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.app.ingest.ActionEventRequest;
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
 * <b>CHARACTERIZATION TEST OF A KNOWN, UNFIXED LIMIT</b> - EVIDENCE-GRADE-POLICY-v0 ACTION A2, case T9.
 * It asserts what the system DOES today, not what it should do, and it is named and placed so that nobody
 * can mistake it for a fix. It is here because the limit is invisible otherwise, and because the day
 * someone implements grade promotion properly, this test will go red and force them to read this comment.
 *
 * <h2>The limit</h2>
 *
 * <p>An acta's evidence grade is fixed at sealing time. A rail confirmation that arrives LATER - which is
 * the normal case, since witness mode ingests events after the fact and rails settle on their own
 * schedule - has nowhere to go. The only thing a client can do is submit the action AGAIN with the
 * confirmation attached, and that is not a promotion: it is a SECOND ECONOMIC ACTION as far as this build
 * is concerned.
 *
 * <p>Three consequences, all asserted below:
 * <ol>
 *   <li><b>the principal is debited TWICE</b> for one real payment;</li>
 *   <li><b>two actas exist for one action</b>, and NOTHING links them - the second carries no field
 *       naming the first, so an auditor reading the chain sees two payments to the same counterparty for
 *       the same amount and cannot tell that one of them never happened;</li>
 *   <li>the per-day cadence bucket is consumed twice, so a legitimate later payment can be refused
 *       {@code PER_DAY_MAX_EXCEEDED} because of a re-ingest.</li>
 * </ol>
 *
 * <h2>What closes it, when someone does</h2>
 *
 * <p>The {@code grade-amendment} record shape sketched in the beta-2 manifest (A3): a record carrying
 * {@code supersedesActaId}, {@code supersedeReason}, {@code gradeBefore} / {@code gradeAfter} and
 * <b>no ledger effect</b>. Until then the honest instruction to a design partner is: submit the action
 * ONCE, with the confirmation if you have it, and accept {@code DECLARED} if you do not.
 *
 * <p><b>UPDATED 2026-09-20 (open-list item R1 of the 2026-09-19 verification) - READ THIS.</b> The
 * second method below USED TO ASSERT that a re-ingest under the SAME {@code clientActionRef} with a
 * late rail confirmation returned the original acta and silently discarded the confirmation. That
 * is exactly the behaviour R1 changes, and the header above always said this test would go red the
 * day someone implemented it. It did. The method now asserts the REFUSAL
 * ({@code CLIENT_ACTION_REF_EVIDENCE_DIFFERS}, HTTP 409) and, unchanged, that the grade still does
 * not rise, because a refusal is not a promotion either: the underlying problem - an acta seals its
 * evidence at signing time and there is no amendment record - is STILL OPEN. What changed is that
 * the client is now TOLD instead of having its evidence absorbed in silence.
 *
 * <p>The FIRST method is untouched: with no {@code clientActionRef} the double debit and the two
 * unlinked actas are still exactly what happens.
 */
class LateRailPromotionCharacterizationTest {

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

    @Test
    void lateRailPromotionByReIngest_doubleDebits_andLeavesTwoUnlinkedActas_KNOWN_LIMIT(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        LedgerBook ledger = new LedgerBook();
        ActaStore store = newStore(keyDir, registry, ledger);
        Mandate m = registry.register(mandate());

        // 1. The action is witnessed with no rail confirmation yet: grade DECLARED.
        ActaRecord declared = store.ingest(new ActionEventRequest(m.mandateId(), m.version(), "pay",
                "vendor-a", 50_000L, "USD", "rail-ref", "intent-hash", null, null, null, null));
        long balanceAfterDeclared = ledger.balanceOf("principal:acme-corp:USD");

        assertEquals("DECLARED", declared.evidenceGrade());
        assertEquals(50_000L, declared.cumulativeDayTotalMinorIncludingThis());

        // 2. The rail settles. The only way to get the confirmation onto the record is to submit again.
        ActaRecord attested = store.ingest(new ActionEventRequest(m.mandateId(), m.version(), "pay",
                "vendor-a", 50_000L, "USD", "rail-ref", "intent-hash", null, Instant.now(),
                new ActionEventRequest.RailConfirmationRequest("rail-tx-1", 50_000L, "USD", "vendor-a"), null));
        long balanceAfterAttested = ledger.balanceOf("principal:acme-corp:USD");

        assertEquals("ATTESTED", attested.evidenceGrade(), "the grade DID rise - that is the tempting part");

        // (a) THE PRINCIPAL WAS DEBITED TWICE for one real payment.
        assertEquals(balanceAfterDeclared - 50_000L, balanceAfterAttested,
                "KNOWN LIMIT: re-ingesting to attach a late rail confirmation moves money a SECOND time");

        // (b) TWO ACTAS EXIST AND NOTHING LINKS THEM.
        assertEquals(2, store.all().size());
        assertNotEquals(declared.actaId(), attested.actaId());
        assertNull(attested.clientActionRefOrNull(),
                "no field on the second acta names the first; there is no supersedesActaId in this format");
        assertEquals(declared.hash(), attested.previousHash(),
                "they are chain NEIGHBOURS, which is not the same as one superseding the other - an "
                        + "auditor sees two payments, not one payment and a correction");

        // (c) THE CADENCE BUCKET WAS CONSUMED TWICE.
        assertEquals(100_000L, attested.cumulativeDayTotalMinorIncludingThis(),
                "KNOWN LIMIT: one real payment of 50,000 consumed 100,000 of the principal's daily cap");
    }

    /** The other branch, REWRITTEN 2026-09-20 (item R1): WITH an idempotency key there is still no
     *  double debit, the grade still does not rise - and the client is now REFUSED BY NAME instead
     *  of getting a 201 that quietly swallows the confirmation it just sent. The KNOWN LIMIT this
     *  class exists for is unchanged and still open: an acta seals its evidence at signing time. */
    @Test
    void withAClientActionRef_theLateConfirmationIsRefusedByName_andTheGradeStillDoesNotRise_KNOWN_LIMIT(
            @TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        LedgerBook ledger = new LedgerBook();
        ActaStore store = newStore(keyDir, registry, ledger);
        Mandate m = registry.register(mandate());

        ActaRecord declared = store.ingest(new ActionEventRequest(m.mandateId(), m.version(), "pay",
                "vendor-a", 50_000L, "USD", "rail-ref", "intent-hash", null, null, null, null, "invoice-7"));
        long afterDeclared = ledger.balanceOf("principal:acme-corp:USD");

        com.agentnotary.app.ingest.IngestRefusedException refusal = org.junit.jupiter.api.Assertions
                .assertThrows(com.agentnotary.app.ingest.IngestRefusedException.class,
                        () -> store.ingest(new ActionEventRequest(m.mandateId(), m.version(), "pay",
                                "vendor-a", 50_000L, "USD", "rail-ref", "intent-hash", null, Instant.now(),
                                new ActionEventRequest.RailConfirmationRequest("rail-tx-1", 50_000L, "USD",
                                        "vendor-a"), null, "invoice-7")));

        assertEquals("CLIENT_ACTION_REF_EVIDENCE_DIFFERS", refusal.code(), refusal.getMessage());
        assertEquals(409, refusal.httpStatus());
        assertEquals(afterDeclared, ledger.balanceOf("principal:acme-corp:USD"), "no second debit");
        assertEquals("DECLARED", declared.evidenceGrade(),
                "KNOWN LIMIT, UNCHANGED: the grade does NOT rise. The client is now told so instead of "
                        + "being handed a 201 with its confirmation discarded, but only a grade-amendment "
                        + "record actually closes this.");
        assertTrue(store.all().size() == 1);
    }
}
