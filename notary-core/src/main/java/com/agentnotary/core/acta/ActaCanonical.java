package com.agentnotary.core.acta;

import com.agentnotary.core.ledger.LedgerEffect;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.HumanApproval;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.model.RailConfirmation;
import com.agentnotary.core.verifier.Verdict;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.Comparator;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Deterministic, dependency-free hashing for an acta. Reused pattern: the pipe-joined canonical
 * string + SHA-256 hex approach is lifted from LedgerMind's {@code JournalChainer.entryHash} /
 * {@code sha256Hex} (same author; see
 * {@code C:\me\MCPs finance 1\ledgermind\src\main\java\com\ledgermind\ledger\JournalChainer.java}).
 *
 * <p>TWO-LAYER HASH, to avoid a circular dependency between "the hash covers the verdicts" and "the
 * verdicts need the hash" (chain-continuity is one of the six invariants):
 * <ol>
 *   <li>{@code coreHash} = SHA-256 of the record's FACTS ONLY (mandate snapshot, event, rail
 *       confirmation, approval, ledger effect, cumulative day total, plus the sealed attributes
 *       below). Computable before any verdict exists.</li>
 *   <li>The six verdicts are computed FROM those facts (see {@code ActaBuilder}).</li>
 *   <li>{@code hash} (the sealed, chained, SIGNED hash) = SHA-256 of
 *       {@code previousHash | coreHash | canonicalVerdicts}. This is what gets chained and signed, and
 *       it DOES cover the verdicts: tampering a verdict without re-signing is caught by
 *       {@code InvariantVerifier.chainContinuity} recomputing this value.</li>
 * </ol>
 *
 * <p><b>FIXED 2026-09-17 (independent verification 2026-09-17, finding A, the worst one).</b> Three
 * fields an acta DISPLAYS were outside the signed facts: {@code evidenceGrade}, {@code chainSeq} and
 * {@code signatureAlgorithm}. Measured on the shipped {@code acta-verify.jar} against a real
 * demo-produced acta: editing {@code evidenceGrade} from DECLARED to ATTESTED, or {@code chainSeq}
 * from 1 to 7, or {@code signatureAlgorithm} from ML-DSA-65 to RSA-512, each still printed
 * {@code OVERALL: PASS} with exit code 0. A counterparty was being told, by the product's own tool,
 * that an unattested action had been rail-attested. All three now live in {@link SignedAttributes} and
 * are therefore inside {@code coreHash}.
 *
 * <p><b>FORMAT VERSION.</b> Because the signed byte string changed, an acta produced by the earlier
 * build can no longer be re-hashed by this one. That has to be an explicit REFUSAL with a reason, never
 * a silent re-hash: every acta now declares {@link #ACTA_FORMAT_VERSION}, that version is itself inside
 * the signed facts, and {@code ActaOfflineVerifier} / {@code ChainAuditor} refuse any other value (or a
 * missing one, which is exactly what a pre-2026-09-17 beta-1 acta looks like) with
 * {@code ACTA_FORMAT_UNSUPPORTED}. The signature domain string is bumped in lockstep so a v1 signature
 * can never be replayed onto a v2 message.
 */
public final class ActaCanonical {

    public static final String GENESIS_HASH = "0".repeat(64);

    /** The acta wire/hash format this build produces AND the only one it will verify. v1 was the
     *  unversioned beta-1 format (2026-09-15), whose signed facts omitted evidenceGrade, chainSeq and
     *  signatureAlgorithm; a v1 acta carries no {@code actaFormatVersion} field at all. */
    public static final String ACTA_FORMAT_VERSION = "agent-notary-acta/v2";

    /** Domain-separation prefix for the signed message. Bumped to v2 alongside the format version so a
     *  signature produced over the v1 facts can never verify as a v2 acta, even by coincidence. */
    public static final String SIGNATURE_DOMAIN = "agent-notary:acta:v2:";

    private ActaCanonical() {
    }

    /**
     * The attributes an acta DISPLAYS and must therefore SIGN. Grouped into one carrier rather than six
     * more positional parameters, so a caller cannot silently transpose two of them;
     * {@link #canonicalFacts(ActaRecord)} builds it from a record, so the builder and every verifier
     * provably hash the same field list.
     *
     * @param approvalFirstUse notary-observed: was this approval id seen for the FIRST time at ingest?
     *                         (AV-2 single-use enforcement. An offline verifier cannot know this, so the
     *                         notary's observation is recorded AND signed.)
     * @param railTransactionFirstUse notary-observed: was this rail transaction id seen for the FIRST
     *                         time at ingest? (CC-1 / RM-3 idempotency; same reasoning.)
     */
    public record SignedAttributes(String actaFormatVersion, String evidenceGrade, long chainSeq,
                                   String signatureAlgorithm, boolean approvalFirstUse,
                                   boolean railTransactionFirstUse) {
    }

    /** Builds the canonical facts string for an already-assembled record. This is the form every
     *  VERIFIER uses, so a verifier can never drift from the builder's field list. */
    public static String canonicalFacts(ActaRecord record) {
        return canonicalFacts(record.actaId(), record.notaryTimestamp(), record.railTimestampOrNull(),
                record.mandateSnapshot(), record.event(), record.railConfirmationOrNull(), record.approvalOrNull(),
                record.cumulativeDayTotalMinorIncludingThis(), record.ledgerEffect(), record.maxTimestampSkewSeconds(),
                new SignedAttributes(record.actaFormatVersion(), record.evidenceGrade(), record.chainSeq(),
                        record.signatureAlgorithm(), record.approvalFirstUse(), record.railTransactionFirstUse()));
    }

    public static String canonicalFacts(String actaId, Instant notaryTimestamp, Instant railTimestampOrNull,
                                        MandateSnapshot mandate, ActionEventCore event, RailConfirmation railOrNull,
                                        HumanApproval approvalOrNull, long cumulativeDayTotalMinorIncludingThis,
                                        LedgerEffect ledgerEffect, long maxTimestampSkewSeconds,
                                        SignedAttributes attributes) {
        StringBuilder sb = new StringBuilder();
        sb.append(actaId).append('|')
                .append(notaryTimestamp).append('|')
                .append(orEmpty(railTimestampOrNull)).append('|')
                .append(mandate.mandateId()).append('|').append(mandate.version()).append('|')
                .append(mandate.perTransactionMaxMinor()).append('|').append(mandate.perDayMaxMinor()).append('|')
                .append(sortedJoin(mandate.allowedCurrencies())).append('|')
                .append(sortedJoin(mandate.counterpartyAllowList())).append('|')
                .append(sortedJoin(mandate.counterpartyDenyList())).append('|')
                .append(mandate.approvalRequiredThresholdMinor() == null ? "" : mandate.approvalRequiredThresholdMinor()).append('|')
                .append(mandate.validFrom()).append('|').append(mandate.validUntil()).append('|')
                .append(event.actionType()).append('|').append(event.counterpartyId()).append('|')
                .append(event.amountMinor()).append('|').append(event.currency()).append('|')
                .append(event.railReference() == null ? "" : event.railReference()).append('|')
                .append(event.agentIntentHash()).append('|').append(event.occurredAt()).append('|')
                .append(railOrNull == null ? "" : railOrNull.railTransactionId()).append('|')
                .append(railOrNull == null ? "" : String.valueOf(railOrNull.amountMinor())).append('|')
                .append(railOrNull == null ? "" : railOrNull.currency()).append('|')
                .append(railOrNull == null ? "" : railOrNull.counterpartyId()).append('|')
                // AV-2 fix: the approval's single-use id is hashed too, so the id an acta claims to
                // have consumed cannot be swapped after the fact.
                .append(approvalOrNull == null ? "" : approvalOrNull.approvalId()).append('|')
                .append(approvalOrNull == null ? "" : approvalOrNull.approverId()).append('|')
                .append(approvalOrNull == null ? "" : String.valueOf(approvalOrNull.approvedAt())).append('|')
                .append(approvalOrNull == null || approvalOrNull.validUntil() == null ? "" : approvalOrNull.validUntil()).append('|')
                // AV-1 fix: the approval's OWN declared binding (which action it was actually issued
                // for) is hashed too, so tampering it post-hoc is caught the same way as any other field.
                .append(approvalOrNull == null ? "" : approvalOrNull.mandateId()).append('|')
                .append(approvalOrNull == null ? "" : String.valueOf(approvalOrNull.mandateVersion())).append('|')
                .append(approvalOrNull == null ? "" : approvalOrNull.counterpartyId()).append('|')
                .append(approvalOrNull == null ? "" : String.valueOf(approvalOrNull.amountMinor())).append('|')
                .append(approvalOrNull == null ? "" : approvalOrNull.currency()).append('|')
                .append(cumulativeDayTotalMinorIncludingThis).append('|')
                .append(ledgerEffect.debitAccountId()).append('|').append(ledgerEffect.creditAccountId()).append('|')
                .append(ledgerEffect.debitPreBalanceMinor()).append('|').append(ledgerEffect.debitPostBalanceMinor()).append('|')
                .append(ledgerEffect.creditPreBalanceMinor()).append('|').append(ledgerEffect.creditPostBalanceMinor())
                .append('|').append(maxTimestampSkewSeconds)
                // 2026-09-17 finding A: these four DISPLAYED fields were outside the signature.
                .append('|').append(attributes.actaFormatVersion())
                .append('|').append(attributes.evidenceGrade())
                .append('|').append(attributes.chainSeq())
                .append('|').append(attributes.signatureAlgorithm())
                // Notary-observed single-use facts (AV-2, CC-1/RM-3), signed so they cannot be flipped.
                .append('|').append(attributes.approvalFirstUse())
                .append('|').append(attributes.railTransactionFirstUse());
        return sb.toString();
    }

    public static String coreHash(String canonicalFacts) {
        return sha256Hex(canonicalFacts);
    }

    public static String canonicalVerdicts(List<Verdict> verdicts) {
        return verdicts.stream()
                .sorted(Comparator.comparing(Verdict::rule))
                .map(v -> v.rule() + ":" + (v.pass() ? "PASS" : "FAIL") + ":" + v.detail())
                .collect(Collectors.joining("||"));
    }

    public static String sealedHash(String previousHash, String coreHash, String canonicalVerdicts) {
        return sha256Hex(previousHash + "|" + coreHash + "|" + canonicalVerdicts);
    }

    public static byte[] signatureMessage(String sealedHash) {
        return (SIGNATURE_DOMAIN + sealedHash).getBytes(StandardCharsets.UTF_8);
    }

    /** {@code null} when the record's declared format is the one this build signs and verifies;
     *  otherwise a caller-printable reason why it is refused. An unknown format is never re-hashed. */
    public static String formatRejectionReasonOrNull(ActaRecord record) {
        String declared = record.actaFormatVersion();
        if (declared == null || declared.isBlank()) {
            return "ACTA_FORMAT_UNSUPPORTED: this acta declares no format version. It was produced by the "
                    + "pre-2026-09-17 beta-1 build, whose signed facts did NOT cover evidenceGrade, chainSeq "
                    + "or signatureAlgorithm, so re-hashing it here would silently accept a weaker guarantee. "
                    + "Re-notarize the action with this build (expected format " + ACTA_FORMAT_VERSION + ").";
        }
        if (!ACTA_FORMAT_VERSION.equals(declared)) {
            return "ACTA_FORMAT_UNSUPPORTED: acta declares format " + declared + " but this build signs and "
                    + "verifies " + ACTA_FORMAT_VERSION + " only.";
        }
        return null;
    }

    private static String orEmpty(Object o) {
        return o == null ? "" : o.toString();
    }

    private static String sortedJoin(Set<String> values) {
        if (values == null || values.isEmpty()) {
            return "";
        }
        return values.stream().sorted().collect(Collectors.joining(","));
    }

    public static String sha256Hex(String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(64);
            for (byte b : digest) {
                sb.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }
}
