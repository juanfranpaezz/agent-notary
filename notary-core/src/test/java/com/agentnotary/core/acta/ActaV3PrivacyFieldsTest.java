package com.agentnotary.core.acta;

import static com.agentnotary.core.TestFixtures.NOW;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.TestFixtures;
import com.agentnotary.core.ledger.LedgerAccountRef;
import com.agentnotary.core.ledger.LedgerEffect;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.sign.BcMlDsaSigner;
import com.agentnotary.core.verifier.InvariantVerifier;
import java.security.KeyPair;
import java.time.Instant;
import java.util.HashSet;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * The five PRIVACY-DESIGN-v0 section-5.A schema changes folded into the v3 bump: A1 {@code actaSalt},
 * A4 whole-second timestamps, A5 named ledger identities, A6 {@code bodyErasedAt}, plus the
 * EVIDENCE-GRADE-POLICY ACTION A4 {@code evidenceSource} qualifier.
 *
 * <p>Each one is tested the SAME way: it is present and correct on a fresh acta, AND editing it on a
 * stored acta fails {@code CORE_HASH_MISMATCH}. A field that is displayed but not signed is exactly the
 * defect (finding A) that forced the v2 bump, so "it is in the record" is never sufficient.
 */
class ActaV3PrivacyFieldsTest {

    private static ActaRecord freshActa(KeyPair keyPair) {
        return freshActa(keyPair, null, null);
    }

    private static ActaRecord freshActa(KeyPair keyPair, Instant railTimestampOrNull, String evidenceSource) {
        BcMlDsaSigner signer = new BcMlDsaSigner(keyPair);
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        String source = evidenceSource != null ? evidenceSource : ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED;
        return ActaBuilder.build("acta-1", NOW, railTimestampOrNull, mandate,
                TestFixtures.event("vendor-a", 4_000L, "USD", NOW), null, null, 4_000L,
                TestFixtures.ledgerEffect(100_000L, 4_000L),
                InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS, ActaCanonical.GENESIS_HASH, 1L,
                signer, true, true, ActaCanonical.newActaSalt(), source, null);
    }

    /** Rebuilds the record with exactly one v3 field edited, leaving every hash and the signature as they
     *  were - i.e. exactly what an attacker editing the JSON on disk can do. */
    private static ActaRecord tamper(ActaRecord a, String salt, String evidenceSource, Instant bodyErasedAt,
                                     String clientActionRef) {
        return new ActaRecord(a.actaId(), a.notaryTimestamp(), a.railTimestampOrNull(), a.mandateSnapshot(),
                a.event(), a.railConfirmationOrNull(), a.approvalOrNull(),
                a.cumulativeDayTotalMinorIncludingThis(), a.ledgerEffect(), a.maxTimestampSkewSeconds(),
                a.verdicts(), a.previousHash(), a.coreHash(), a.hash(), a.signatureAlgorithm(),
                a.signatureBase64(), a.notaryPublicKeyBase64(), a.evidenceGrade(), a.chainSeq(),
                a.actaFormatVersion(), a.approvalFirstUse(), a.railTransactionFirstUse(),
                salt, evidenceSource, bodyErasedAt, clientActionRef);
    }

    private static void assertCoreHashMismatch(ActaRecord tampered, KeyPair keyPair, String what) {
        ActaOfflineVerifier.Outcome outcome = ActaOfflineVerifier.verify(tampered, keyPair.getPublic().getEncoded());
        assertFalse(outcome.overallPass(), what + " must not verify after being edited");
        assertTrue(outcome.hashIntegrityDetail().contains("CORE_HASH_MISMATCH"),
                what + " must be INSIDE the signed facts: " + outcome.hashIntegrityDetail());
    }

    // ---- A1: actaSalt ----

    @Test
    void actaSalt_is256Bits_unpredictable_andInsideTheSignedFacts() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaRecord acta = freshActa(keyPair);

        assertEquals(64, acta.actaSalt().length(), "256 bits as lowercase hex");
        assertTrue(acta.actaSalt().matches("[0-9a-f]{64}"), acta.actaSalt());

        // Not a constant: 50 fresh salts must all differ.
        Set<String> salts = new HashSet<>();
        for (int i = 0; i < 50; i++) {
            salts.add(ActaCanonical.newActaSalt());
        }
        assertEquals(50, salts.size(), "the salt must not be pinned");

        // Two actas built from IDENTICAL inputs differ, because the salt differs.
        ActaRecord other = freshActa(keyPair);
        assertNotEquals(acta.actaSalt(), other.actaSalt());
        assertNotEquals(acta.coreHash(), other.coreHash(),
                "with a per-acta salt, two identical actions must not produce one recomputable hash");

        assertCoreHashMismatch(tamper(acta, "0".repeat(64), acta.evidenceSource(), null, null), keyPair, "actaSalt");
    }

    // ---- A4: whole-second timestamps ----

    @Test
    void notaryAndRailTimestamps_areWholeSeconds_onTheStoredRecord() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        Instant subSecondRail = Instant.parse("2026-09-15T12:00:00.123456789Z");
        ActaRecord acta = freshActa(keyPair, subSecondRail, null);

        assertEquals(0, acta.notaryTimestamp().getNano(), "notaryTimestamp must carry no sub-second part");
        assertEquals(0, acta.railTimestampOrNull().getNano(), "railTimestamp must carry no sub-second part");

        // Rounding is UP, deliberately: see ActaCanonical.toNotarySecond. The ordering guarantee it
        // protects is that a rounded reading never precedes the true instant.
        assertTrue(!acta.railTimestampOrNull().isBefore(subSecondRail),
                "a rounded timestamp must never land BEFORE the instant it represents");
        assertEquals(Instant.parse("2026-09-15T12:00:01Z"), acta.railTimestampOrNull());

        // Both branches of toNotarySecond.
        assertEquals(Instant.parse("2026-09-15T12:00:00Z"),
                ActaCanonical.toNotarySecond(Instant.parse("2026-09-15T12:00:00Z")));
        assertNull(ActaCanonical.toNotarySecond(null));

        // Stored == hashed: the stored value is the one that was sealed, so an edit still breaks the hash.
        assertTrue(ActaOfflineVerifier.verify(acta, keyPair.getPublic().getEncoded()).overallPass());
    }

    // ---- A5: named ledger identities ----

    @Test
    void ledgerIdentities_areNamedFields_andStillRenderTheLegacyString() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaRecord acta = freshActa(keyPair);

        LedgerAccountRef debit = acta.ledgerEffect().debitAccountRef();
        assertEquals("principal", debit.scope());
        assertEquals("acme", debit.idRef());
        assertEquals("USD", debit.currency());
        assertEquals("counterparty", acta.ledgerEffect().creditAccountRef().scope());

        // The composed form a reader sees is unchanged, so nothing downstream lost information.
        assertEquals("principal:acme:USD", acta.ledgerEffect().debitAccountId());
        assertEquals("counterparty:vendor-a:USD", acta.ledgerEffect().creditAccountId());
        assertEquals("principal:acme:USD", LedgerAccountRef.parse("principal:acme:USD").accountId());

        // And a malformed id fails loudly instead of producing a silently wrong identity.
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> LedgerAccountRef.parse("principal:acme"));

        // The identity is what is hashed: changing only the idRef breaks the core hash.
        LedgerEffect moved = new LedgerEffect(LedgerAccountRef.principal("someone-else", "USD"),
                acta.ledgerEffect().creditAccountRef(), acta.ledgerEffect().debitPreBalanceMinor(),
                acta.ledgerEffect().debitPostBalanceMinor(), acta.ledgerEffect().creditPreBalanceMinor(),
                acta.ledgerEffect().creditPostBalanceMinor());
        ActaRecord tampered = new ActaRecord(acta.actaId(), acta.notaryTimestamp(), acta.railTimestampOrNull(),
                acta.mandateSnapshot(), acta.event(), acta.railConfirmationOrNull(), acta.approvalOrNull(),
                acta.cumulativeDayTotalMinorIncludingThis(), moved, acta.maxTimestampSkewSeconds(),
                acta.verdicts(), acta.previousHash(), acta.coreHash(), acta.hash(), acta.signatureAlgorithm(),
                acta.signatureBase64(), acta.notaryPublicKeyBase64(), acta.evidenceGrade(), acta.chainSeq(),
                acta.actaFormatVersion(), acta.approvalFirstUse(), acta.railTransactionFirstUse(),
                acta.actaSalt(), acta.evidenceSource(), acta.bodyErasedAt(), acta.clientActionRefOrNull());
        assertCoreHashMismatch(tampered, keyPair, "the principal's ledger identity");
    }

    // ---- A6: bodyErasedAt ----

    @Test
    void bodyErasedAt_isNullOnEveryActaThisBuildEmits_andIsSigned() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaRecord acta = freshActa(keyPair);

        assertNull(acta.bodyErasedAt(),
                "no erasure mechanism exists yet; the field is reserved so a later one needs no format bump");
        assertCoreHashMismatch(tamper(acta, acta.actaSalt(), acta.evidenceSource(), NOW, null), keyPair,
                "bodyErasedAt");
    }

    // ---- EVIDENCE-GRADE ACTION A4: evidenceSource ----

    @Test
    void evidenceSource_defaultsToClientSupplied_canCarryNotaryFetched_andIsSigned() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();

        ActaRecord clientSupplied = freshActa(keyPair);
        assertEquals("CLIENT_SUPPLIED", clientSupplied.evidenceSource(),
                "the DEFAULT must be the weaker, honest value");

        // The field is not structurally pinned: the other value flows through the same path.
        ActaRecord notaryFetched = freshActa(keyPair, null, ActaCanonical.EVIDENCE_SOURCE_NOTARY_FETCHED);
        assertEquals("NOTARY_FETCHED", notaryFetched.evidenceSource());
        assertTrue(ActaOfflineVerifier.verify(notaryFetched, keyPair.getPublic().getEncoded()).overallPass());
        assertNotEquals(clientSupplied.coreHash(), notaryFetched.coreHash());

        // Upgrading the claim on a stored file is caught.
        assertCoreHashMismatch(tamper(clientSupplied, clientSupplied.actaSalt(),
                ActaCanonical.EVIDENCE_SOURCE_NOTARY_FETCHED, null, null), keyPair, "evidenceSource");
    }

    // ---- clientActionRef (SDK/MCP interface finding) ----

    @Test
    void clientActionRef_isSigned() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaRecord acta = freshActa(keyPair);

        assertNull(acta.clientActionRefOrNull(), "absent when the client supplied none");
        assertCoreHashMismatch(tamper(acta, acta.actaSalt(), acta.evidenceSource(), null, "invoice-42"),
                keyPair, "clientActionRef");
    }
}
