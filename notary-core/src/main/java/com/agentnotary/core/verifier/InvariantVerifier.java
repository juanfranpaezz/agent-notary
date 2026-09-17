package com.agentnotary.core.verifier;

import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.HumanApproval;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.model.RailConfirmation;
import java.time.Duration;
import java.time.Instant;

/**
 * The six deterministic invariants (ACTA-SPEC-v0.md section 4). No model is involved anywhere in this
 * class: every method is a pure function of its arguments, which is what makes an acta re-derivable
 * offline by a third party (see {@code acta-verify-cli}).
 *
 * <p>Each method returns exactly one {@link Verdict} per invariant name, so an acta always carries
 * exactly six verdicts (never more, never fewer); the SPECIFIC failing sub-rule (e.g. which mandate
 * clause) is named in {@link Verdict#detail()}, not by inventing a seventh rule name.
 */
public final class InvariantVerifier {

    public static final String MONEY_CONSERVATION = "MONEY_CONSERVATION";
    public static final String NO_OVERDRAFT = "NO_OVERDRAFT";
    public static final String MANDATE_RESPECTED = "MANDATE_RESPECTED";
    public static final String APPROVAL_VALID = "APPROVAL_VALID";
    public static final String RAIL_MATCH = "RAIL_MATCH";
    public static final String CHAIN_CONTINUITY = "CHAIN_CONTINUITY";

    private InvariantVerifier() {
    }

    /** Invariant 1: sum of debits == sum of credits for this record. */
    public static Verdict moneyConservation(long debitTotalMinor, long creditTotalMinor) {
        if (debitTotalMinor != creditTotalMinor) {
            return Verdict.fail(MONEY_CONSERVATION,
                    "DEBIT_CREDIT_MISMATCH: debit total " + debitTotalMinor + " != credit total " + creditTotalMinor);
        }
        return Verdict.pass(MONEY_CONSERVATION, "debit total == credit total == " + debitTotalMinor);
    }

    /**
     * Invariant 2: no account balance below its floor (beta-1: floor is always zero; no allow-negative
     * accounts). Checks BOTH legs of the posting.
     *
     * <p>FIXED 2026-09-15 (adversarial review, defect OD-1): the single-leg (debit-only) version of this
     * check was blind to the credit leg going negative. A negative {@code amountMinor} flips which leg
     * actually loses money (debit balance INCREASES, credit balance DECREASES), so a debit-only check
     * could be satisfied while the credit account silently went deeply negative. Combined with OD-2
     * (amountMinor must be positive, checked in {@link #mandateRespected}) this closes the flip entirely:
     * OD-2 stops a negative amount from ever reaching the ledger, and this two-leg check is defense in
     * depth against any OTHER path that could produce a negative-either-leg posting.
     */
    public static Verdict noOverdraft(long debitAccountPostBalanceMinor, long creditAccountPostBalanceMinor) {
        boolean debitNegative = debitAccountPostBalanceMinor < 0;
        boolean creditNegative = creditAccountPostBalanceMinor < 0;
        if (debitNegative && creditNegative) {
            return Verdict.fail(NO_OVERDRAFT, "OVERDRAFT: BOTH legs negative (debit post-balance "
                    + debitAccountPostBalanceMinor + ", credit post-balance " + creditAccountPostBalanceMinor + ")");
        }
        if (debitNegative) {
            return Verdict.fail(NO_OVERDRAFT,
                    "OVERDRAFT: debit account post-balance " + debitAccountPostBalanceMinor + " < 0");
        }
        if (creditNegative) {
            return Verdict.fail(NO_OVERDRAFT,
                    "OVERDRAFT: credit account post-balance " + creditAccountPostBalanceMinor + " < 0");
        }
        return Verdict.pass(NO_OVERDRAFT, "debit post-balance " + debitAccountPostBalanceMinor
                + " and credit post-balance " + creditAccountPostBalanceMinor + " both >= 0");
    }

    /** Default maximum allowed skew between a client-claimed {@code occurredAt} and the notary's own
     *  {@code receivedAt}, used by call sites that do not have a configured value (mainly older tests). */
    public static final long DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS = Duration.ofHours(24).toSeconds();

    /**
     * Invariant 3: amount, counterparty, asset, purpose (action type is recorded but not restricted in
     * beta-1) and cadence inside the mandate limits at the time of the action.
     *
     * <p>FIXED 2026-09-15 (adversarial review): two sub-checks added.
     * <b>OD-2</b> rejects a non-positive {@code amountMinor} — combined with {@link #noOverdraft}'s
     * two-leg check, this closes the negative-amount leg-flip attack. <b>MR-2</b> rejects an
     * {@code occurredAt} too far from the notary's own {@code receivedAt} (clock skew / backdating),
     * named {@code TIMESTAMP_SKEW}, so a client cannot claim an arbitrary time for cadence-window
     * purposes while still being trusted for the mandate's own validity window.
     *
     * @param mandate the mandate SNAPSHOT resolved by the exact id+version the event references, or
     *                {@code null} if that id+version is not on file (a fail on its own).
     * @param cumulativeDayTotalMinorIncludingThis the sum of this principal's amounts for the notary's
     *                UTC-day bucket keyed by {@code receivedAt} (see MR-1: NOT keyed by the
     *                client-controlled {@code occurredAt} — {@code ActaStore} computes this bucket),
     *                INCLUDING this event.
     * @param receivedAt the notary's OWN clock reading when this action was ingested — never
     *                client-controlled.
     * @param maxTimestampSkewSeconds the largest allowed {@code |occurredAt - receivedAt|}, in seconds.
     */
    /** Convenience overload: treats {@code event.occurredAt()} as its own {@code receivedAt} (skew is
     *  always exactly zero, so {@code TIMESTAMP_SKEW} can never fire here). Appropriate when the caller
     *  has no independently-sourced receive time of its own (tests; a pure re-check of the other five
     *  sub-rules). Real ingest call sites ({@code ActaStore}) MUST use the 5-arg overload with a
     *  genuine, independently-captured {@code receivedAt} — see the MR-2 fix in the class javadoc. */
    public static Verdict mandateRespected(MandateSnapshot mandate, ActionEventCore event,
                                           long cumulativeDayTotalMinorIncludingThis) {
        Instant receivedAt = event != null ? event.occurredAt() : Instant.EPOCH;
        return mandateRespected(mandate, event, cumulativeDayTotalMinorIncludingThis, receivedAt,
                DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS);
    }

    public static Verdict mandateRespected(MandateSnapshot mandate, ActionEventCore event,
                                           long cumulativeDayTotalMinorIncludingThis, Instant receivedAt,
                                           long maxTimestampSkewSeconds) {
        if (mandate == null) {
            return Verdict.fail(MANDATE_RESPECTED,
                    "MANDATE_VERSION_UNKNOWN: the referenced mandate id/version is not registered");
        }
        if (event.amountMinor() <= 0) {
            return Verdict.fail(MANDATE_RESPECTED,
                    "INVALID_AMOUNT: amountMinor must be positive, got " + event.amountMinor());
        }
        long skewSeconds = Duration.between(event.occurredAt(), receivedAt).abs().getSeconds();
        if (skewSeconds > maxTimestampSkewSeconds) {
            return Verdict.fail(MANDATE_RESPECTED,
                    "TIMESTAMP_SKEW: claimed occurredAt " + event.occurredAt() + " is " + skewSeconds
                            + "s away from the notary's receivedAt " + receivedAt
                            + " (max allowed " + maxTimestampSkewSeconds + "s)");
        }
        if (event.occurredAt().isBefore(mandate.validFrom())) {
            return Verdict.fail(MANDATE_RESPECTED,
                    "MANDATE_NOT_YET_VALID: action at " + event.occurredAt() + " is before validFrom " + mandate.validFrom());
        }
        if (event.occurredAt().isAfter(mandate.validUntil())) {
            return Verdict.fail(MANDATE_RESPECTED,
                    "MANDATE_EXPIRED: action at " + event.occurredAt() + " is after validUntil " + mandate.validUntil());
        }
        if (!mandate.allowedCurrencies().contains(event.currency())) {
            return Verdict.fail(MANDATE_RESPECTED,
                    "CURRENCY_NOT_ALLOWED: " + event.currency() + " not in " + mandate.allowedCurrencies());
        }
        if (mandate.counterpartyDenyList().contains(event.counterpartyId())) {
            return Verdict.fail(MANDATE_RESPECTED,
                    "COUNTERPARTY_DENIED: " + event.counterpartyId() + " is on the deny list");
        }
        if (!mandate.counterpartyAllowList().isEmpty()
                && !mandate.counterpartyAllowList().contains(event.counterpartyId())) {
            return Verdict.fail(MANDATE_RESPECTED,
                    "COUNTERPARTY_NOT_ALLOWLISTED: " + event.counterpartyId() + " not in " + mandate.counterpartyAllowList());
        }
        if (event.amountMinor() > mandate.perTransactionMaxMinor()) {
            return Verdict.fail(MANDATE_RESPECTED,
                    "PER_TRANSACTION_MAX_EXCEEDED: amount " + event.amountMinor()
                            + " > limit " + mandate.perTransactionMaxMinor());
        }
        if (cumulativeDayTotalMinorIncludingThis > mandate.perDayMaxMinor()) {
            return Verdict.fail(MANDATE_RESPECTED,
                    "PER_DAY_MAX_EXCEEDED: day total " + cumulativeDayTotalMinorIncludingThis
                            + " > limit " + mandate.perDayMaxMinor());
        }
        return Verdict.pass(MANDATE_RESPECTED,
                "amount, currency, counterparty, validity window and per-day cadence all within mandate "
                        + mandate.mandateId() + " v" + mandate.version());
    }

    /**
     * Invariant 4: a human approval is present, BOUND TO THIS SPECIFIC ACTION, before the action, and
     * inside its own validity window, when required.
     *
     * <p>FIXED 2026-09-15 (adversarial review, defect AV-1): previously this checked only presence and
     * timing. An approval genuinely obtained for one action (e.g. a small payment to a named vendor)
     * could be attached verbatim to a completely different action (a larger amount, a different
     * counterparty, even a different mandate version) and would wrongly pass. Now the approval's own
     * declared mandate id/version, counterparty, amount and currency are checked against the actual
     * action; any mismatch fails as {@code APPROVAL_MISMATCH}, naming which field(s) differ.
     */
    public static Verdict approvalPresentWhenRequired(MandateSnapshot mandate, ActionEventCore event,
                                                       HumanApproval approvalOrNull) {
        boolean required = mandate != null && mandate.approvalRequiredThresholdMinor() != null
                && event.amountMinor() >= mandate.approvalRequiredThresholdMinor();
        if (!required) {
            return Verdict.pass(APPROVAL_VALID, "no approval required for this amount under the mandate");
        }
        if (approvalOrNull == null) {
            return Verdict.fail(APPROVAL_VALID,
                    "APPROVAL_MISSING: amount " + event.amountMinor() + " requires human approval "
                            + "(threshold " + mandate.approvalRequiredThresholdMinor() + ") but none was supplied");
        }
        StringBuilder mismatches = new StringBuilder();
        if (!approvalOrNull.mandateId().equals(mandate.mandateId()) || approvalOrNull.mandateVersion() != mandate.version()) {
            mismatches.append("mandate ").append(approvalOrNull.mandateId()).append(" v").append(approvalOrNull.mandateVersion())
                    .append(" != ").append(mandate.mandateId()).append(" v").append(mandate.version()).append("; ");
        }
        if (!approvalOrNull.counterpartyId().equals(event.counterpartyId())) {
            mismatches.append("counterparty ").append(approvalOrNull.counterpartyId())
                    .append(" != ").append(event.counterpartyId()).append("; ");
        }
        if (approvalOrNull.amountMinor() != event.amountMinor()) {
            mismatches.append("amountMinor ").append(approvalOrNull.amountMinor())
                    .append(" != ").append(event.amountMinor()).append("; ");
        }
        if (!approvalOrNull.currency().equals(event.currency())) {
            mismatches.append("currency ").append(approvalOrNull.currency())
                    .append(" != ").append(event.currency()).append("; ");
        }
        if (mismatches.length() > 0) {
            return Verdict.fail(APPROVAL_VALID, "APPROVAL_MISMATCH: this approval was issued for a "
                    + "different action (" + mismatches + ")");
        }
        if (approvalOrNull.approvedAt().isAfter(event.occurredAt())) {
            return Verdict.fail(APPROVAL_VALID,
                    "APPROVAL_AFTER_ACTION: approved at " + approvalOrNull.approvedAt()
                            + " is after the action at " + event.occurredAt());
        }
        if (approvalOrNull.validUntil() != null && approvalOrNull.validUntil().isBefore(event.occurredAt())) {
            return Verdict.fail(APPROVAL_VALID,
                    "APPROVAL_EXPIRED: valid until " + approvalOrNull.validUntil()
                            + " but the action occurred at " + event.occurredAt());
        }
        return Verdict.pass(APPROVAL_VALID,
                "approval by " + approvalOrNull.approverId() + " at " + approvalOrNull.approvedAt() + " is present and within window");
    }

    /** Invariant 5: when a rail confirmation exists, it must match the intent exactly (cross-rail reconciliation). */
    public static Verdict railMatch(ActionEventCore event, RailConfirmation confirmationOrNull) {
        if (confirmationOrNull == null) {
            return Verdict.pass(RAIL_MATCH, "no rail confirmation supplied yet (evidence grade DECLARED)");
        }
        if (confirmationOrNull.amountMinor() != event.amountMinor()) {
            return Verdict.fail(RAIL_MATCH,
                    "RAIL_AMOUNT_MISMATCH: intent " + event.amountMinor() + " vs rail " + confirmationOrNull.amountMinor());
        }
        if (!confirmationOrNull.currency().equals(event.currency())) {
            return Verdict.fail(RAIL_MATCH,
                    "RAIL_CURRENCY_MISMATCH: intent " + event.currency() + " vs rail " + confirmationOrNull.currency());
        }
        if (!confirmationOrNull.counterpartyId().equals(event.counterpartyId())) {
            return Verdict.fail(RAIL_MATCH,
                    "RAIL_COUNTERPARTY_MISMATCH: intent " + event.counterpartyId() + " vs rail " + confirmationOrNull.counterpartyId());
        }
        return Verdict.pass(RAIL_MATCH, "rail confirmation " + confirmationOrNull.railTransactionId() + " matches the intent (evidence grade ATTESTED)");
    }

    /**
     * Invariant 6: previous hash matches, no gap, content has not been rewritten.
     *
     * <p>Three call shapes share this one pure function, each described in the class-level javadoc of
     * {@code ActaCanonical}:
     * <ul>
     *   <li><b>At creation</b>: {@code expectedPreviousHash == declaredPreviousHash} by construction and
     *       {@code declaredHashOrNull} is {@code null} (there is nothing yet to compare) -> always PASS.</li>
     *   <li><b>Offline, single acta</b> ({@code acta-verify-cli}): {@code expectedPreviousHash == declaredPreviousHash}
     *       (no access to the true prior record) but {@code declaredHashOrNull} IS compared against a freshly
     *       recomputed hash of the record's own content -> catches content/verdict tampering.</li>
     *   <li><b>Full chain audit</b> (server-side, walking the whole log): {@code expectedPreviousHash} is the
     *       TRUE previous record's hash, independent of what this record claims -> catches a rewritten
     *       {@code previousHash} pointer even if the record's own content hash is internally consistent.</li>
     * </ul>
     */
    public static Verdict chainContinuity(String expectedPreviousHash, String declaredPreviousHash,
                                          String declaredHashOrNull, String recomputedHashOrNull) {
        if (!expectedPreviousHash.equals(declaredPreviousHash)) {
            return Verdict.fail(CHAIN_CONTINUITY,
                    "CHAIN_PREVIOUS_HASH_MISMATCH: expected previous hash " + expectedPreviousHash
                            + " but the record declares " + declaredPreviousHash);
        }
        if (declaredHashOrNull != null && !declaredHashOrNull.equals(recomputedHashOrNull)) {
            return Verdict.fail(CHAIN_CONTINUITY,
                    "CHAIN_HASH_TAMPERED: declared hash " + declaredHashOrNull
                            + " but the record's content recomputes to " + recomputedHashOrNull);
        }
        return Verdict.pass(CHAIN_CONTINUITY, "linked to previous hash " + expectedPreviousHash
                + (declaredHashOrNull != null ? "; content hash recomputes" : ""));
    }
}
