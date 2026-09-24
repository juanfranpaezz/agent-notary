package com.agentnotary.app.acta;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.app.ingest.ActionEventRequest;
import com.agentnotary.app.ingest.IdentifierPrivacyGuard;
import com.agentnotary.app.ingest.IngestRefusedException;
import com.agentnotary.app.keys.NotaryKeyManager;
import com.agentnotary.core.acta.ActaCanonical;
import com.agentnotary.core.acta.ActaRecord;
import com.agentnotary.core.ledger.LedgerBook;
import com.agentnotary.core.mandate.MandateRegistry;
import com.agentnotary.core.model.Mandate;
import com.agentnotary.core.model.MandateRequest;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * PERMANENT REGRESSION TESTS for the beta-2 hardening that lands in the INGEST path, driven through the
 * real {@code ActaStore.ingest} a client reaches, not through a pure function in isolation:
 *
 * <ul>
 *   <li>open item O5 / attack N6 - the single-use approval namespace was GLOBAL across tenants;</li>
 *   <li>the SDK/MCP interface finding - a retried {@code POST /api/actions} double-debited, because the
 *       only idempotency key the notary had was a rail transaction id that an unsettled action does not
 *       have;</li>
 *   <li>the same finding's second half - a null currency reached the ledger, mutated two account balances
 *       under an account id containing the literal {@code "null"}, and only then threw;</li>
 *   <li>PRIVACY-DESIGN change C2 - identifiers that are really personal or payment data;</li>
 *   <li>PRIVACY-DESIGN change A4 - whole-second notary timestamps on the emitted acta.</li>
 * </ul>
 */
class ActaStoreBeta2HardeningTest {

    private static final Instant WIDE_FROM = Instant.parse("2026-01-01T00:00:00Z");
    private static final Instant WIDE_UNTIL = Instant.parse("2027-01-01T00:00:00Z");

    private static ActaStore newStore(Path keyDir, MandateRegistry registry, LedgerBook ledger) {
        System.setProperty(NotaryKeyManager.ENV_VAR, keyDir.toString());
        return new ActaStore(registry, ledger, new NotaryKeyManager(), "PT24H");
    }

    private static MandateRequest mandate(String principalId, Long approvalThreshold) {
        return new MandateRequest(principalId, "agent-007", WIDE_FROM, WIDE_UNTIL, 10_000_000L, 100_000_000L,
                Set.of("USD"), Set.of(), Set.of(), approvalThreshold, Set.of("cfo@acme", "cfo-jane", "jane.doe@example.com"), 1_000_000_000L);
    }

    private static ActionEventRequest action(Mandate m, String counterparty, long amountMinor) {
        return new ActionEventRequest(m.mandateId(), m.version(), "pay", counterparty, amountMinor, "USD",
                "rail-ref", "intent-hash", null, null, null, null);
    }

    private static ActionEventRequest approvedAction(Mandate m, String approvalId, long amountMinor) {
        return new ActionEventRequest(m.mandateId(), m.version(), "pay", "vendor-a", amountMinor, "USD",
                "rail-ref", "intent-hash", null, null, null,
                new ActionEventRequest.HumanApprovalRequest(approvalId, "cfo-jane",
                        Instant.now().minusSeconds(60), Instant.now().plusSeconds(86_400), m.mandateId(), m.version(), "vendor-a",
                        amountMinor, "USD", "fixture-approval-signature-not-a-credential"));
    }

    private static boolean failedWith(ActaRecord acta, String code) {
        return acta.verdicts().stream().anyMatch(v -> !v.pass() && v.code().equals(code));
    }

    // ---- O5 / N6: the approval namespace is per principal ----

    /**
     * THE CROSS-TENANT DENIAL OF SERVICE. Tenant A uses {@code approval-1}; tenant B then presents its
     * OWN, legitimately issued {@code approval-1} on its own mandate. At 464889a tenant B was refused
     * {@code APPROVAL_REPLAYED} - so any party could burn any approval id for everyone else, and
     * {@code approval-1} is exactly what a first integration produces.
     */
    @Test
    void twoTenantsMayEachUseTheirOwnApprovalId_O5(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry, new LedgerBook());
        Mandate tenantA = registry.register(mandate("acme-corp", 1_000L));
        Mandate tenantB = registry.register(mandate("beta-corp", 1_000L));

        ActaRecord a = store.ingest(approvedAction(tenantA, "approval-1", 50_000L));
        ActaRecord b = store.ingest(approvedAction(tenantB, "approval-1", 50_000L));

        assertTrue(a.allPass(), a.verdicts().toString());
        assertTrue(b.allPass(),
                "a second PRINCIPAL's own approval-1 must not be burnt by the first: " + b.verdicts());
    }

    /** THE DOES-NOT-FIRE SIDE, and the one that matters more: within ONE principal, a replay is still
     *  refused. Scoping the namespace must not have opened AV-2 back up. */
    @Test
    void theSamePrincipalReplayingAnApprovalId_isStillRefused_AV2(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry, new LedgerBook());
        Mandate tenantA = registry.register(mandate("acme-corp", 1_000L));

        ActaRecord first = store.ingest(approvedAction(tenantA, "approval-1", 50_000L));
        ActaRecord replay = store.ingest(approvedAction(tenantA, "approval-1", 50_000L));

        assertTrue(first.allPass(), first.verdicts().toString());
        assertFalse(replay.allPass());
        assertTrue(failedWith(replay, "APPROVAL_REPLAYED"), replay.verdicts().toString());
    }

    /** And a replay across two mandates of the SAME principal is still refused - the namespace is the
     *  principal, not the mandate, precisely so this stays closed. */
    @Test
    void onePrincipalCannotReplayOneApprovalAcrossItsOwnTwoMandates(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry, new LedgerBook());
        Mandate first = registry.register(mandate("acme-corp", 1_000L));
        Mandate second = registry.register(mandate("acme-corp", 1_000L));

        store.ingest(approvedAction(first, "approval-1", 50_000L));
        ActaRecord replay = store.ingest(approvedAction(second, "approval-1", 50_000L));

        assertFalse(replay.allPass());
        assertTrue(failedWith(replay, "APPROVAL_REPLAYED"), replay.verdicts().toString());
    }

    // ---- SDK/MCP finding: clientActionRef idempotency ----

    /**
     * A RETRIED SUBMISSION IS NOT A SECOND PAYMENT. The most likely thing that happens to any HTTP client
     * is a timeout followed by a retry; at 464889a that produced a second acta, a second chain link and a
     * second debit, because the only idempotency key was the rail transaction id - which an action that
     * has not settled yet does not have.
     */
    @Test
    void aRepeatedClientActionRef_returnsTheSameActa_withNoSecondLedgerEffect(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        LedgerBook ledger = new LedgerBook();
        ActaStore store = newStore(keyDir, registry, ledger);
        Mandate m = registry.register(mandate("acme-corp", null));

        ActionEventRequest request = new ActionEventRequest(m.mandateId(), m.version(), "pay", "vendor-a",
                50_000L, "USD", "rail-ref", "intent-hash", null, null, null, null, "invoice-42");

        ActaRecord first = store.ingest(request);
        long balanceAfterFirst = ledger.balanceOf("principal:acme-corp:USD");
        long dayTotalAfterFirst = first.cumulativeDayTotalMinorIncludingThis();

        ActaRecord retry = store.ingest(request);

        assertEquals(first.actaId(), retry.actaId(), "a retry must return the ORIGINAL acta");
        assertEquals(first.coreHash(), retry.coreHash());
        assertEquals(first.hash(), retry.hash());
        assertSame(first, retry, "byte for byte the same record, not a rebuilt equivalent");
        assertEquals(balanceAfterFirst, ledger.balanceOf("principal:acme-corp:USD"),
                "a retry must not debit the principal a second time");
        assertEquals(dayTotalAfterFirst, retry.cumulativeDayTotalMinorIncludingThis(),
                "a retry must not consume the per-day cadence bucket a second time");
        assertEquals(1, store.all().size(), "a retry must not append a second record to the chain");
    }

    /** THE DOES-NOT-FIRE SIDE: two DIFFERENT refs, or none at all, still produce two actas. The guard must
     *  not collapse genuinely distinct actions. */
    @Test
    void differentClientActionRefs_produceTwoActas(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry, new LedgerBook());
        Mandate m = registry.register(mandate("acme-corp", null));

        ActaRecord a = store.ingest(new ActionEventRequest(m.mandateId(), m.version(), "pay", "vendor-a",
                50_000L, "USD", "rail-ref", "intent-hash", null, null, null, null, "invoice-42"));
        ActaRecord b = store.ingest(new ActionEventRequest(m.mandateId(), m.version(), "pay", "vendor-a",
                50_000L, "USD", "rail-ref", "intent-hash", null, null, null, null, "invoice-43"));

        assertNotEquals(a.actaId(), b.actaId());
        assertEquals(2, store.all().size());
        assertEquals("invoice-42", a.clientActionRefOrNull());
        assertEquals("invoice-43", b.clientActionRefOrNull());
    }

    /** The ref is namespaced per PRINCIPAL, so two tenants may each use "invoice-1". */
    @Test
    void twoPrincipalsMayEachUseTheSameClientActionRef(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry, new LedgerBook());
        Mandate a = registry.register(mandate("acme-corp", null));
        Mandate b = registry.register(mandate("beta-corp", null));

        ActaRecord first = store.ingest(new ActionEventRequest(a.mandateId(), a.version(), "pay", "vendor-a",
                50_000L, "USD", "rail-ref", "intent-hash", null, null, null, null, "invoice-1"));
        ActaRecord second = store.ingest(new ActionEventRequest(b.mandateId(), b.version(), "pay", "vendor-a",
                50_000L, "USD", "rail-ref", "intent-hash", null, null, null, null, "invoice-1"));

        assertNotEquals(first.actaId(), second.actaId());
        assertEquals(2, store.all().size());
    }

    @Test
    void withoutAClientActionRef_theOldBehaviourIsUnchanged(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry, new LedgerBook());
        Mandate m = registry.register(mandate("acme-corp", null));

        ActaRecord a = store.ingest(action(m, "vendor-a", 50_000L));

        // CHANGED 2026-09-22 (finding A24). This test previously ASSERTED the defect: with no
        // clientActionRef the identical action was witnessed twice, two actas were emitted and the
        // principal was debited twice (measured 999000000 -> 998000000), and that was recorded here as
        // a KNOWN LIMIT. It is no longer a limit. With no key the notary now falls back to a fingerprint
        // of the submission itself and REFUSES the repeat, because a retry after a timeout and a genuine
        // second payment are the same bytes and silently accepting either answer is wrong. The escape
        // hatch, stated in the refusal, is to send a distinct clientActionRef for a genuine second
        // payment. The assertion is inverted deliberately and the old expectation is quoted above.
        IngestRefusedException refused = assertThrows(IngestRefusedException.class,
                () -> store.ingest(action(m, "vendor-a", 50_000L)));
        assertEquals(ActaStore.DUPLICATE_ACTION_NO_CLIENT_ACTION_REF, refused.code());
        assertEquals(ActaStore.CLIENT_ACTION_REF_REUSED_HTTP_STATUS, refused.httpStatus(),
                "the no-key duplicate mirrors the keyed conflict status rather than inventing one");
        assertNull(a.clientActionRefOrNull());
    }

    // ---- refusals BEFORE any ledger mutation ----

    @Test
    void aNullCurrency_isRefusedBeforeTheLedgerIsTouched(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        LedgerBook ledger = new LedgerBook();
        ActaStore store = newStore(keyDir, registry, ledger);
        Mandate m = registry.register(mandate("acme-corp", null));

        ActionEventRequest bad = new ActionEventRequest(m.mandateId(), m.version(), "pay", "vendor-a",
                50_000L, null, "rail-ref", "intent-hash", null, null, null, null);

        IngestRefusedException e = assertThrows(IngestRefusedException.class, () -> store.ingest(bad));
        assertEquals("INGEST_FIELD_MISSING", e.code());
        assertTrue(e.getMessage().contains("currency"), e.getMessage());

        assertEquals(0, store.all().size(), "no acta may be emitted");
        assertEquals(0L, ledger.balanceOf("principal:acme-corp:null"),
                "nothing may have been posted under a 'null' account id");
        assertTrue(ledger.allPostings().isEmpty(), "the ledger must be completely untouched");
    }

    @Test
    void aNullCounterparty_isRefusedBeforeTheLedgerIsTouched(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        LedgerBook ledger = new LedgerBook();
        ActaStore store = newStore(keyDir, registry, ledger);
        Mandate m = registry.register(mandate("acme-corp", null));

        IngestRefusedException e = assertThrows(IngestRefusedException.class,
                () -> store.ingest(new ActionEventRequest(m.mandateId(), m.version(), "pay", null,
                        50_000L, "USD", "rail-ref", "intent-hash", null, null, null, null)));

        assertEquals("INGEST_FIELD_MISSING", e.code());
        assertTrue(ledger.allPostings().isEmpty());
        assertEquals(0, store.all().size());
    }

    @Test
    void aCounterpartyThatIsReallyACardNumber_isRefused(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        LedgerBook ledger = new LedgerBook();
        ActaStore store = newStore(keyDir, registry, ledger);
        Mandate m = registry.register(mandate("acme-corp", null));

        IngestRefusedException e = assertThrows(IngestRefusedException.class,
                () -> store.ingest(action(m, "4111111111111111", 50_000L)));

        assertEquals(IdentifierPrivacyGuard.REFUSAL_CODE, e.code());
        assertTrue(ledger.allPostings().isEmpty(), "nothing may be sealed into a permanent chain");
        assertEquals(0, store.all().size());
    }

    @Test
    void anApproverIdThatIsReallyAnEmail_isRefused(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry, new LedgerBook());
        Mandate m = registry.register(mandate("acme-corp", 1_000L));

        ActionEventRequest bad = new ActionEventRequest(m.mandateId(), m.version(), "pay", "vendor-a",
                50_000L, "USD", "rail-ref", "intent-hash", null, null, null,
                new ActionEventRequest.HumanApprovalRequest("apr-1", "jane.doe@example.com",
                        Instant.now().minusSeconds(60), Instant.now().plusSeconds(86_400), m.mandateId(), m.version(), "vendor-a",
                        50_000L, "USD", "fixture-approval-signature-not-a-credential"));

        IngestRefusedException e = assertThrows(IngestRefusedException.class, () -> store.ingest(bad));
        assertEquals(IdentifierPrivacyGuard.REFUSAL_CODE, e.code());
        assertEquals(0, store.all().size());
    }

    /** THE DOES-NOT-FIRE SIDE for all four refusals: an ordinary request is witnessed exactly as before. */
    @Test
    void anOrdinaryRequest_isStillWitnessed(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        LedgerBook ledger = new LedgerBook();
        ActaStore store = newStore(keyDir, registry, ledger);
        Mandate m = registry.register(mandate("acme-corp", null));

        ActaRecord acta = store.ingest(action(m, "vendor-a", 50_000L));

        assertTrue(acta.allPass(), acta.verdicts().toString());
        assertEquals(1, store.all().size());
        assertEquals(1, ledger.allPostings().size());
    }

    /** A witness-mode RULE violation is still WITNESSED, never refused - the two paths must stay distinct
     *  or the product stops being a witness. */
    @Test
    void aRuleViolation_isStillWitnessedNotRefused(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry, new LedgerBook());
        Mandate m = registry.register(new MandateRequest("acme-corp", "agent-007", WIDE_FROM, WIDE_UNTIL,
                10_000L, 25_000L, Set.of("USD"), Set.of(), Set.of(), null, 100_000L));

        ActaRecord acta = store.ingest(action(m, "vendor-a", 15_000L));

        assertFalse(acta.allPass(), "the acta must FAIL");
        assertTrue(failedWith(acta, "PER_TRANSACTION_MAX_EXCEEDED"), acta.verdicts().toString());
        assertEquals(1, store.all().size(), "but it must still have been emitted and chained");
    }

    // ---- A4: whole-second timestamps on the emitted acta ----

    @Test
    void theEmittedActaCarriesAWholeSecondNotaryTimestamp(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry, new LedgerBook());
        Mandate m = registry.register(mandate("acme-corp", null));

        ActaRecord acta = store.ingest(new ActionEventRequest(m.mandateId(), m.version(), "pay", "vendor-a",
                50_000L, "USD", "rail-ref", "intent-hash", null,
                Instant.parse("2026-09-15T12:00:00.123456789Z"), null, null));

        assertEquals(0, acta.notaryTimestamp().getNano(), "no sub-second fingerprint on the acta");
        assertEquals(Instant.parse("2026-09-15T12:00:01Z"), acta.railTimestampOrNull());
        assertEquals(ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, acta.evidenceSource(),
                "the ingest path can only ever produce CLIENT_SUPPLIED, and says so");
        assertEquals(64, acta.actaSalt().length());
    }

    /** A machine consumer must be able to SEE which canonical rule was not checked. */
    @Test
    void anEmittedActaReportsTheChainCheckItDidNotPerform(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry, new LedgerBook());
        Mandate m = registry.register(mandate("acme-corp", null));

        ActaRecord acta = store.ingest(action(m, "vendor-a", 50_000L));

        assertEquals(List.of("CHAIN_CONTINUITY"), acta.unperformedChecks());
        assertTrue(acta.allPass(), "allPass stays true for an honest acta - which is exactly why a "
                + "consumer must read unperformedChecks() instead of only the boolean");
    }
}
