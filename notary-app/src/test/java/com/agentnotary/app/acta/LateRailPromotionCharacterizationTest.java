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
 * <p>NOTE: with a {@code clientActionRef} the double debit does NOT happen - the retry returns the
 * original acta - but the grade then does not rise either, which is a different shape of the same
 * unsolved problem. Both branches are asserted here.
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

    /** The other branch: WITH an idempotency key the double debit disappears, but so does the promotion.
     *  Stated so the workaround is not mistaken for a fix either. */
    @Test
    void withAClientActionRef_thereIsNoDoubleDebitButAlsoNoPromotion_KNOWN_LIMIT(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        LedgerBook ledger = new LedgerBook();
        ActaStore store = newStore(keyDir, registry, ledger);
        Mandate m = registry.register(mandate());

        ActaRecord declared = store.ingest(new ActionEventRequest(m.mandateId(), m.version(), "pay",
                "vendor-a", 50_000L, "USD", "rail-ref", "intent-hash", null, null, null, null, "invoice-7"));
        long afterDeclared = ledger.balanceOf("principal:acme-corp:USD");

        ActaRecord secondAttempt = store.ingest(new ActionEventRequest(m.mandateId(), m.version(), "pay",
                "vendor-a", 50_000L, "USD", "rail-ref", "intent-hash", null, Instant.now(),
                new ActionEventRequest.RailConfirmationRequest("rail-tx-1", 50_000L, "USD", "vendor-a"), null,
                "invoice-7"));

        assertEquals(declared.actaId(), secondAttempt.actaId(), "no second acta: the money is safe");
        assertEquals(afterDeclared, ledger.balanceOf("principal:acme-corp:USD"), "no second debit");
        assertEquals("DECLARED", secondAttempt.evidenceGrade(),
                "KNOWN LIMIT: and the grade does NOT rise - the confirmation the client just supplied is "
                        + "silently discarded. A grade-amendment record is what actually closes this.");
        assertTrue(store.all().size() == 1);
    }
}
