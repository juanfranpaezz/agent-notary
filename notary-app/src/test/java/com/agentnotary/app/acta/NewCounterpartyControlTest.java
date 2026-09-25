package com.agentnotary.app.acta;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.app.ingest.ActionEventRequest;
import com.agentnotary.app.keys.NotaryKeyManager;
import com.agentnotary.core.acta.ActaCanonical;
import com.agentnotary.core.acta.ActaJson;
import com.agentnotary.core.acta.ActaRecord;
import com.agentnotary.core.ledger.LedgerBook;
import com.agentnotary.core.mandate.MandateRegistry;
import com.agentnotary.core.model.Mandate;
import com.agentnotary.core.model.MandateRequest;
import com.agentnotary.core.verifier.InvariantVerifier;
import com.agentnotary.core.verifier.Verdict;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Four-controls Run 1 (dec-189, manifest AC-1.1 .. AC-1.7): N7 "destinatario nuevo" through the real
 * ingest path ({@link ActaStore#ingest}), both ways, from the paper's attack case (ch03 section 3.4:
 * "Un pago de USD 1,00 a una cuenta que esta en la lista de permitidos, pero que nadie vio nunca antes,
 * pasa limpio"). Witness mode throughout: every FAIL acta here is still signed and still posts.
 */
class NewCounterpartyControlTest {

    @TempDir
    static Path keyDir;

    private static final String PRINCIPAL = "acme-n7";

    @BeforeAll
    static void keys() {
        System.setProperty(NotaryKeyManager.ENV_VAR, keyDir.toString());
    }

    private static MandateRequest request(Boolean newCounterpartyRequiresApproval) {
        return new MandateRequest(PRINCIPAL, "agent-n7", Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2027-06-01T00:00:00Z"), 1_000_000L, 5_000_000L, Set.of("USD"),
                Set.of("seller-new-7", "seller-known", "seller-x"), Set.of(), 200_000L, Set.of("cfo-1"),
                10_000_000L, newCounterpartyRequiresApproval);
    }

    private static ActaStore store(MandateRegistry registry, Clock clock) {
        return new ActaStore(registry, new LedgerBook(), new NotaryKeyManager(), "P365D", clock);
    }

    private static ActionEventRequest pay(Mandate m, String type, String counterparty, long amount, boolean approved) {
        String ref = UUID.randomUUID().toString();
        Instant now = Instant.now();
        ActionEventRequest.HumanApprovalRequest approval = !approved ? null
                : new ActionEventRequest.HumanApprovalRequest("approval-" + ref, "cfo-1", now.minusSeconds(60),
                        now.plusSeconds(3_600), m.mandateId(), m.version(), counterparty, amount, "USD",
                        "approver-signature-present-not-verified");
        return new ActionEventRequest(m.mandateId(), m.version(), type, counterparty, amount, "USD",
                "rail-ref-" + ref, "intent-" + ref, null, null, null, approval, "n7-" + ref);
    }

    private static Verdict verdict(ActaRecord acta, String rule) {
        return acta.verdicts().stream().filter(v -> rule.equals(v.rule())).findFirst().orElseThrow();
    }

    private static void assertApproval(ActaRecord acta, boolean pass, String code) {
        Verdict v = verdict(acta, InvariantVerifier.APPROVAL_VALID);
        assertEquals(pass, v.pass(), v.detail());
        assertEquals(code, v.code(), v.detail());
    }

    @Test
    void oneDollarToNeverSeenAllowlistedPayee_failsApprovalMissingNewCounterparty() {
        MandateRegistry registry = new MandateRegistry();
        Mandate m = registry.register(request(true));
        ActaStore store = store(registry, Clock.systemUTC());

        ActaRecord acta = store.ingest(pay(m, "pay", "seller-new-7", 100L, false));

        assertApproval(acta, false, InvariantVerifier.APPROVAL_MISSING_NEW_COUNTERPARTY);
        assertTrue(verdict(acta, InvariantVerifier.MANDATE_RESPECTED).pass(),
                verdict(acta, InvariantVerifier.MANDATE_RESPECTED).detail());
        assertEquals(Boolean.TRUE, acta.counterpartyNewUnderMandate());
        assertEquals(ActaCanonical.ACTA_FORMAT_VERSION_V5, acta.actaFormatVersion());
        // Witness mode: signed, appended, and the money moved on the shadow ledger.
        assertFalse(acta.signatureBase64().isBlank());
        assertEquals(acta, store.find(acta.actaId()).orElseThrow());
        assertEquals(100L, acta.ledgerEffect().debitPreBalanceMinor() - acta.ledgerEffect().debitPostBalanceMinor());
    }

    @Test
    void secondPaymentToApprovedPayee_differentSpelling_passesNotRequired() {
        MandateRegistry registry = new MandateRegistry();
        Mandate m = registry.register(request(true));
        ActaStore store = store(registry, Clock.systemUTC());

        ActaRecord first = store.ingest(pay(m, "pay", "seller-known", 100L, true));
        assertApproval(first, true, "APPROVAL_VALID_OK");
        assertTrue(verdict(first, InvariantVerifier.MANDATE_RESPECTED).pass());

        ActaRecord second = store.ingest(pay(m, "pay", " Seller-Known ", 100L, false));
        assertApproval(second, true, "APPROVAL_NOT_REQUIRED");
        assertEquals(Boolean.FALSE, second.counterpartyNewUnderMandate());
    }

    @Test
    void failedFirstPayment_doesNotLaunderPayee_secondStillFails() {
        MandateRegistry registry = new MandateRegistry();
        Mandate m = registry.register(request(true));
        ActaStore store = store(registry, Clock.systemUTC());

        ActaRecord first = store.ingest(pay(m, "pay", "seller-x", 100L, false));
        ActaRecord second = store.ingest(pay(m, "pay", "seller-x", 100L, false));

        assertApproval(first, false, InvariantVerifier.APPROVAL_MISSING_NEW_COUNTERPARTY);
        assertApproval(second, false, InvariantVerifier.APPROVAL_MISSING_NEW_COUNTERPARTY);
        assertEquals(Boolean.TRUE, second.counterpartyNewUnderMandate(),
                "a payee seen only in a FAILED acta must still read NEW");
    }

    @Test
    void newPayeeWithValidSignedAllowlistedApproval_passes_thenNextUnapprovedPasses() {
        MandateRegistry registry = new MandateRegistry();
        Mandate m = registry.register(request(true));
        ActaStore store = store(registry, Clock.systemUTC());

        ActaRecord approved = store.ingest(pay(m, "pay", "seller-new-7", 100L, true));
        assertApproval(approved, true, "APPROVAL_VALID_OK");
        assertEquals(Boolean.TRUE, approved.counterpartyNewUnderMandate(), "it WAS new when approved");

        ActaRecord next = store.ingest(pay(m, "pay", "seller-new-7", 150L, false));
        assertApproval(next, true, "APPROVAL_NOT_REQUIRED");
        assertEquals(Boolean.FALSE, next.counterpartyNewUnderMandate());
    }

    @Test
    void payeeSeenUnderMandateA_isNewUnderMandateB() {
        MandateRegistry registry = new MandateRegistry();
        Mandate a = registry.register(request(true));
        Mandate b = registry.register(request(true));
        ActaStore store = store(registry, Clock.systemUTC());

        assertApproval(store.ingest(pay(a, "pay", "seller-known", 100L, true)), true, "APPROVAL_VALID_OK");
        ActaRecord underB = store.ingest(pay(b, "pay", "seller-known", 100L, false));
        assertApproval(underB, false, InvariantVerifier.APPROVAL_MISSING_NEW_COUNTERPARTY);
        assertEquals(Boolean.TRUE, underB.counterpartyNewUnderMandate());
    }

    @Test
    void payeeSeenUnderV1_isNotNewUnderV2_sameMandateId() {
        MandateRegistry registry = new MandateRegistry();
        Mandate v1 = registry.register(request(true));
        ActaStore store = store(registry, Clock.systemUTC());
        assertApproval(store.ingest(pay(v1, "pay", "seller-known", 100L, true)), true, "APPROVAL_VALID_OK");

        MandateRequest amended = new MandateRequest(PRINCIPAL, "agent-n7", null,
                Instant.parse("2027-06-01T00:00:00Z"), 1_000_000L, 5_000_000L, Set.of("USD"),
                Set.of("seller-new-7", "seller-known", "seller-x"), Set.of(), 200_000L, Set.of("cfo-1"),
                10_000_000L, true);
        Mandate v2 = registry.amend(v1.mandateId(), amended);
        assertEquals(2, v2.version());
        assertEquals(Boolean.TRUE, v2.newCounterpartyRequiresApproval());

        ActaRecord underV2 = store.ingest(pay(v2, "pay", "seller-known", 100L, false));
        assertApproval(underV2, true, "APPROVAL_NOT_REQUIRED");
        assertEquals(Boolean.FALSE, underV2.counterpartyNewUnderMandate());
    }

    @Test
    void payeeApprovedUnderFlagOffV1_isSeenUnderFlagOnV2() {
        // Gate amend 2026-09-25: "any version" includes a version whose mandate did NOT declare the rule.
        // The test above registers v1 with the flag ON, so a regression that records a payee as seen only
        // while the flag is on (planted defect P12) passed every N7 test. This one registers v1 with it OFF.
        MandateRegistry registry = new MandateRegistry();
        Mandate v1 = registry.register(request(null));
        assertNull(v1.newCounterpartyRequiresApproval());
        ActaStore store = store(registry, Clock.systemUTC());
        ActaRecord underV1 = store.ingest(pay(v1, "pay", "seller-known", 100L, true));
        assertEquals(ActaCanonical.ACTA_FORMAT_VERSION, underV1.actaFormatVersion());
        assertTrue(verdict(underV1, InvariantVerifier.MANDATE_RESPECTED).pass());
        assertTrue(verdict(underV1, InvariantVerifier.APPROVAL_VALID).pass());

        MandateRequest amended = new MandateRequest(PRINCIPAL, "agent-n7", null,
                Instant.parse("2027-06-01T00:00:00Z"), 1_000_000L, 5_000_000L, Set.of("USD"),
                Set.of("seller-new-7", "seller-known", "seller-x"), Set.of(), 200_000L, Set.of("cfo-1"),
                10_000_000L, true);
        Mandate v2 = registry.amend(v1.mandateId(), amended);
        assertEquals(2, v2.version());
        assertEquals(Boolean.TRUE, v2.newCounterpartyRequiresApproval());

        ActaRecord underV2 = store.ingest(pay(v2, "pay", "seller-known", 100L, false));
        assertEquals(Boolean.FALSE, underV2.counterpartyNewUnderMandate(),
                "a payee approved under the flag-off v1 must count as seen under the flag-on v2");
        assertApproval(underV2, true, "APPROVAL_NOT_REQUIRED");
    }

    @Test
    void flagOff_samePlantedPayment_passes_andEmitsV4() {
        for (Boolean off : new Boolean[] {null, Boolean.FALSE}) {
            MandateRegistry registry = new MandateRegistry();
            Mandate m = registry.register(request(off));
            assertNull(m.newCounterpartyRequiresApproval(), "false is normalised to absent");
            ActaStore store = store(registry, Clock.systemUTC());

            ActaRecord acta = store.ingest(pay(m, "pay", "seller-new-7", 100L, false));

            assertApproval(acta, true, "APPROVAL_NOT_REQUIRED");
            assertEquals(ActaCanonical.ACTA_FORMAT_VERSION, acta.actaFormatVersion());
            assertNull(acta.counterpartyNewUnderMandate());
            String json = ActaJson.toJson(acta);
            assertFalse(json.contains("counterpartyNewUnderMandate"), json);
            assertFalse(json.contains("newCounterpartyRequiresApproval"), json);
        }
    }

    @Test
    void refundFromNeverSeenCounterparty_flagOn_fails_documentedLimit() {
        MandateRegistry registry = new MandateRegistry();
        Mandate m = registry.register(request(true));
        ActaStore store = store(registry, Clock.systemUTC());

        ActaRecord refund = store.ingest(pay(m, "refund", "seller-new-7", 100L, false));

        // Documented limit L5-bis: action type is client-declared, so a refund does not dodge N7.
        assertApproval(refund, false, InvariantVerifier.APPROVAL_MISSING_NEW_COUNTERPARTY);
    }

    @Test
    void injectedClock_isTheNotaryReceiveTime() {
        MandateRegistry registry = new MandateRegistry();
        Mandate m = registry.register(request(true));
        Instant planted = Instant.parse("2026-10-05T23:50:00Z");
        ActaStore store = store(registry, Clock.fixed(planted, ZoneOffset.UTC));

        ActaRecord acta = store.ingest(pay(m, "pay", "seller-known", 100L, false));

        assertEquals(planted, acta.notaryTimestamp());
    }
}
