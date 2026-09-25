package com.agentnotary.app.ingest;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.app.acta.ActaStore;
import com.agentnotary.app.keys.NotaryKeyManager;
import com.agentnotary.app.mandate.MandateController;
import com.agentnotary.core.acta.ActaOfflineVerifier;
import com.agentnotary.core.acta.ActaRecord;
import com.agentnotary.core.ledger.LedgerBook;
import com.agentnotary.core.mandate.MandateRegistry;
import com.agentnotary.core.model.Mandate;
import com.agentnotary.core.model.MandateRequest;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Base64;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.web.server.ResponseStatusException;

/**
 * Finding N3 (2026-09-17 21:45 verification, attack V6) at the INGEST boundary. The canonical encoding now
 * refuses a string that is not well-formed UTF-16 (an unpaired surrogate), so the two HTTP entry points
 * must refuse the same input BEFORE anything is posted or registered - as a {@code 400} with a name, not
 * as a {@code 500} from inside the builder. Fired both ways: a lone surrogate is refused; a real astral
 * character (a well-formed surrogate PAIR) goes through, is signed, and verifies offline.
 */
class MalformedIdentifierIngestGuardTest {

    private static final String LONE_HIGH = "\uD800";
    private static final String EMOJI = "😀";
    private static final Instant WIDE_FROM = Instant.parse("2026-01-01T00:00:00Z");
    private static final Instant WIDE_UNTIL = Instant.parse("2027-01-01T00:00:00Z");

    private static ActaStore newStore(Path keyDir, MandateRegistry registry, LedgerBook ledger) {
        System.setProperty(NotaryKeyManager.ENV_VAR, keyDir.toString());
        return new ActaStore(registry, ledger, new NotaryKeyManager(), "PT24H");
    }

    private static MandateRequest mandate(String principalId, Set<String> denyList) {
        return new MandateRequest(principalId, "agent-007", WIDE_FROM, WIDE_UNTIL, 10_000_000L, 100_000_000L,
                Set.of("USD"), Set.of(), denyList, null, 1_000_000_000L);
    }

    private static ActionEventRequest action(Mandate m, String counterparty, String ref) {
        return new ActionEventRequest(m.mandateId(), m.version(), "pay", counterparty, 3_000L, "USD",
                "rail-ref", "intent-hash", null, null, null, null, ref);
    }

    // ---- action ingest: FIRES ----

    @Test
    void aLoneSurrogateCounterparty_isRefusedByName_beforeAnyLedgerMutation(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        LedgerBook ledger = new LedgerBook();
        ActaStore store = newStore(keyDir, registry, ledger);
        Mandate m = registry.register(mandate("acme-corp", Set.of()));

        IngestRefusedException refused = assertThrows(IngestRefusedException.class,
                () -> store.ingest(action(m, "vendor-" + LONE_HIGH, null)));

        assertEquals("INGEST_FIELD_MALFORMED", refused.code(), refused.getMessage());
        assertTrue(refused.getMessage().contains("counterpartyId"), refused.getMessage());
        assertTrue(ledger.allPostings().isEmpty(), "nothing posted");
        assertEquals(0, store.all().size(), "no acta");
    }

    @Test
    void aLoneSurrogateClientActionRef_isRefusedByName(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry, new LedgerBook());
        Mandate m = registry.register(mandate("acme-corp", Set.of()));

        IngestRefusedException refused = assertThrows(IngestRefusedException.class,
                () -> store.ingest(action(m, "vendor-a", "ref-" + LONE_HIGH)));
        assertEquals("INGEST_FIELD_MALFORMED", refused.code());
        assertTrue(refused.getMessage().contains("clientActionRef"), refused.getMessage());
        assertEquals(0, store.all().size());
    }

    @Test
    void aLoneSurrogateInsideTheRailConfirmation_isRefusedByName(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry, new LedgerBook());
        Mandate m = registry.register(mandate("acme-corp", Set.of()));
        ActionEventRequest bad = new ActionEventRequest(m.mandateId(), m.version(), "pay", "vendor-a", 3_000L,
                "USD", "rail-ref", "intent-hash", null, null,
                new ActionEventRequest.RailConfirmationRequest("tx-" + LONE_HIGH, 3_000L, "USD", "vendor-a"),
                null, null);

        IngestRefusedException refused = assertThrows(IngestRefusedException.class, () -> store.ingest(bad));
        assertEquals("INGEST_FIELD_MALFORMED", refused.code());
        assertTrue(refused.getMessage().contains("railConfirmation.railTransactionId"), refused.getMessage());
        assertEquals(0, store.all().size());
    }

    // ---- action ingest: DOES NOT FIRE ----

    @Test
    void aWellFormedEmojiCounterparty_isWitnessed_signed_andVerifiesOffline(@TempDir Path keyDir) {
        MandateRegistry registry = new MandateRegistry();
        ActaStore store = newStore(keyDir, registry, new LedgerBook());
        Mandate m = registry.register(mandate("acme-corp", Set.of()));

        ActaRecord acta = store.ingest(action(m, "vendor-" + EMOJI, "ref-" + EMOJI));

        assertNotNull(acta);
        assertEquals("vendor-" + EMOJI, acta.event().counterpartyId());
        assertEquals("ref-" + EMOJI, acta.clientActionRefOrNull());
        assertTrue(acta.allPass(), acta.verdicts().toString());
        ActaOfflineVerifier.Outcome outcome = ActaOfflineVerifier.verify(acta,
                Base64.getDecoder().decode(acta.notaryPublicKeyBase64()));
        assertTrue(outcome.overallPass(), outcome.toString());
        assertEquals(1, store.all().size());
    }

    // ---- mandate registration: FIRES ----
    //
    // UPDATED 2026-09-20 (open-list item R3 of the 2026-09-19 verification) - READ THIS. The three
    // tests below asserted a ResponseStatusException. They now assert an IngestRefusedException,
    // because that is what the mandate path throws since R3. NOTHING about the behaviour they pin
    // changed - still 400, still the same name, still nothing registered - and they are STRICTLY
    // STRONGER now: a ResponseStatusException's reason is hidden by Spring by default, so the name
    // these tests checked never reached the wire (the verifier measured the bare
    // {"timestamp","status","error","path"} body on rows 41 and 42). The code they assert on is now
    // a real field of the response body, pinned over a socket by MandateRefusalShapeHttpTest.

    @Test
    void aMandateWithALoneSurrogatePrincipal_isRefused400ByName() {
        MandateController controller = new MandateController(new MandateRegistry());

        com.agentnotary.app.ingest.IngestRefusedException e =
                assertThrows(com.agentnotary.app.ingest.IngestRefusedException.class,
                        () -> controller.register(mandate("acme-" + LONE_HIGH, Set.of())));

        assertEquals(400, e.httpStatus());
        assertEquals("INGEST_FIELD_MALFORMED", e.code());
        assertTrue(e.getMessage().contains("INGEST_FIELD_MALFORMED"), e.getMessage());
        assertTrue(e.getMessage().contains("principalId"), e.getMessage());
    }

    @Test
    void aMandateWithALoneSurrogateDenyListEntry_isRefused400ByName() {
        MandateRegistry registry = new MandateRegistry();
        MandateController controller = new MandateController(registry);

        com.agentnotary.app.ingest.IngestRefusedException e =
                assertThrows(com.agentnotary.app.ingest.IngestRefusedException.class,
                        () -> controller.register(mandate("acme-corp", Set.of("scammer-" + LONE_HIGH))));

        assertEquals(400, e.httpStatus());
        assertTrue(e.getMessage().contains("counterpartyDenyList"), e.getMessage());
        assertEquals(0, registry.registeredCount(), "nothing registered"); // round 5: ids are opaque, count instead
    }

    @Test
    void anAmendmentWithALoneSurrogateAgentId_isRefused400ByName() {
        MandateRegistry registry = new MandateRegistry();
        MandateController controller = new MandateController(registry);
        Mandate v1 = controller.register(mandate("acme-corp", Set.of()));
        MandateRequest badAmendment = new MandateRequest("acme-corp", "agent-" + LONE_HIGH, null, WIDE_UNTIL,
                10_000_000L, 100_000_000L, Set.of("USD"), Set.of(), Set.of(), null, 1_000_000_000L);

        com.agentnotary.app.ingest.IngestRefusedException e =
                assertThrows(com.agentnotary.app.ingest.IngestRefusedException.class,
                        () -> controller.amend(v1.mandateId(), badAmendment));

        assertEquals(400, e.httpStatus());
        assertTrue(e.getMessage().contains("agentId"), e.getMessage());
        assertEquals(1, registry.allVersions(v1.mandateId()).size(), "no version 2 was created");
    }

    // ---- mandate registration: DOES NOT FIRE ----

    @Test
    void aWellFormedMandate_withAnEmojiDenyListEntry_registers() {
        MandateController controller = new MandateController(new MandateRegistry());

        Mandate m = controller.register(mandate("acme-corp", Set.of("scammer-" + EMOJI)));

        assertNotNull(m);
        assertEquals(1, m.version());
        assertTrue(m.counterpartyDenyList().contains("scammer-" + EMOJI));
    }
}
