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
 *       confirmation, approval, ledger effect, cumulative day total). Computable before any verdict
 *       exists.</li>
 *   <li>The six verdicts are computed FROM those facts (see {@code ActaBuilder}).</li>
 *   <li>{@code hash} (the sealed, chained, SIGNED hash) = SHA-256 of
 *       {@code previousHash | coreHash | canonicalVerdicts}. This is what gets chained and signed, and
 *       it DOES cover the verdicts: tampering a verdict without re-signing is caught by
 *       {@code InvariantVerifier.chainContinuity} recomputing this value.</li>
 * </ol>
 */
public final class ActaCanonical {

    public static final String GENESIS_HASH = "0".repeat(64);
    public static final String SIGNATURE_DOMAIN = "agent-notary:acta:v0:";

    private ActaCanonical() {
    }

    public static String canonicalFacts(String actaId, Instant notaryTimestamp, Instant railTimestampOrNull,
                                        MandateSnapshot mandate, ActionEventCore event, RailConfirmation railOrNull,
                                        HumanApproval approvalOrNull, long cumulativeDayTotalMinorIncludingThis,
                                        LedgerEffect ledgerEffect, long maxTimestampSkewSeconds) {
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
                .append('|').append(maxTimestampSkewSeconds);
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
