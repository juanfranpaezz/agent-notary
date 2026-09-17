package com.agentnotary.core.verifier;

import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.HumanApproval;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.model.RailConfirmation;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;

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

    /**
     * The ONE identifier normaliser used everywhere an identifier is COMPARED (deny/allow lists here,
     * ledger account keys and cadence bucket keys in {@code ActaStore}). Deliberately a single shared
     * function: two normalisers that drift apart reopen exactly the hole this closes.
     *
     * <p>FIXED 2026-09-17 (independent verification, defects MR-6 and OD-7). Measured on beta-1: with
     * {@code scammer-x} on the deny list, paying {@code Scammer-X} and {@code " scammer-x"} both PASSED,
     * and one principal spelled two ways got two independent shadow balances.
     */
    public static String normalizeId(String id) {
        return id == null ? null : id.trim().toLowerCase(Locale.ROOT);
    }

    private static Set<String> normalizeAll(Set<String> ids) {
        if (ids == null || ids.isEmpty()) {
            return Set.of();
        }
        return ids.stream().map(InvariantVerifier::normalizeId).collect(Collectors.toUnmodifiableSet());
    }

    /**
     * Invariant 1: the record's two ledger legs balance AND the movement is the one the action DECLARED.
     *
     * <p><b>FIXED 2026-09-17 (independent verification, finding D).</b> The old two-argument form was a
     * DECORATIVE safeguard: {@code LedgerBook.post} sets {@code debitPost = debitPre - amount} and
     * {@code creditPost = creditPre + amount}, and {@code LedgerEffect} derives both totals from exactly
     * those numbers, so they were equal BY CONSTRUCTION for every acta the system could produce -
     * measured {@code [true x 7]} over seven hostile amounts, i.e. structurally PINNED, an instrument
     * that could only ever return one answer. Nothing compared the ledger effect to
     * {@code event.amountMinor()}, so an acta declaring {@code amountMinor=100} while its effect moved
     * 100,000,000 verified {@code OVERALL: PASS} (case MC-8). The check is now BOUND to the action:
     *
     * <ul>
     *   <li>the two legs must still balance ({@code DEBIT_CREDIT_MISMATCH}), and</li>
     *   <li>the amount that moved must equal the declared amount when that amount is positive, or be
     *       exactly zero when the declared amount is non-positive (a non-positive amount is refused
     *       before it reaches the ledger by the OD-2 gate, so no movement is the correct expectation) -
     *       otherwise {@code LEDGER_EFFECT_NOT_BOUND_TO_ACTION}.</li>
     * </ul>
     *
     * @param declaredAmountMinor the action's own {@code amountMinor}.
     */
    public static Verdict moneyConservation(long debitTotalMinor, long creditTotalMinor, long declaredAmountMinor) {
        if (debitTotalMinor != creditTotalMinor) {
            return Verdict.fail(MONEY_CONSERVATION,
                    "DEBIT_CREDIT_MISMATCH: debit total " + debitTotalMinor + " != credit total " + creditTotalMinor);
        }
        long expectedMovement = Math.max(declaredAmountMinor, 0L);
        if (debitTotalMinor != expectedMovement) {
            return Verdict.fail(MONEY_CONSERVATION,
                    "LEDGER_EFFECT_NOT_BOUND_TO_ACTION: the action declares amountMinor " + declaredAmountMinor
                            + " but this record's ledger effect moves " + debitTotalMinor
                            + " (expected " + expectedMovement + ")");
        }
        return Verdict.pass(MONEY_CONSERVATION,
                "debit total == credit total == the declared amount == " + debitTotalMinor);
    }

    /**
     * Legacy two-argument form: checks ONLY that the two legs balance, with no binding to the action.
     * Kept because that narrower property is what the pre-existing unit tests were written against, but
     * it is NOT what {@code ActaBuilder} or {@code ActaOfflineVerifier} call any more - they use the
     * three-argument, action-bound form above. Do not introduce this into a verdict-bearing path.
     */
    @Deprecated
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
     * <p>FIXED 2026-09-15 (adversarial review): <b>OD-2</b> rejects a non-positive {@code amountMinor};
     * <b>MR-2</b> rejects an {@code occurredAt} too far from the notary's own {@code receivedAt}.
     *
     * <p><b>FIXED 2026-09-17 (independent verification, findings B and MR-6).</b> Two changes:
     * <ul>
     *   <li><b>The mandate VALIDITY WINDOW is now checked against the notary's own {@code receivedAt},
     *       not the client-supplied {@code occurredAt}.</b> MR-3 was reported closed and was not:
     *       {@code amend()} did tighten the superseded version's {@code validUntil}, but
     *       {@code occurredAt} is client-controlled and bounded only by the 24 h skew guard, so an action
     *       citing a mandate version that had ALREADY been superseded, stamped one hour in the past,
     *       measured {@code allPass=true} with the old, looser limits embedded. Anchoring the window to
     *       {@code receivedAt} removes the client's lever entirely; the skew guard keeps
     *       {@code occurredAt} honest. The window's upper edge is now EXCLUSIVE ({@code !isBefore}) so
     *       the exact-instant and same-clock-tick amendment races also fail.</li>
     *   <li><b>Counterparty comparison is normalised</b> (trim + casefold) on BOTH sides, so
     *       {@code Scammer-X} and {@code " scammer-x"} can no longer walk past a {@code scammer-x} deny
     *       list (MR-6).</li>
     * </ul>
     *
     * @param mandate the mandate SNAPSHOT resolved by the exact id+version the event references, or
     *                {@code null} if that id+version is not on file (a fail on its own).
     * @param cumulativeDayTotalMinorIncludingThis the sum for this (principal, mandate, currency) bucket
     *                over the notary's UTC day keyed by {@code receivedAt} (MR-1: never by the
     *                client-controlled {@code occurredAt}), INCLUDING this event.
     * @param receivedAt the notary's OWN clock reading when this action was ingested - never
     *                client-controlled.
     * @param maxTimestampSkewSeconds the largest allowed {@code |occurredAt - receivedAt|}, in seconds.
     */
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
        if (receivedAt.isBefore(mandate.validFrom())) {
            return Verdict.fail(MANDATE_RESPECTED,
                    "MANDATE_NOT_YET_VALID: action received at " + receivedAt + " (claimed occurredAt "
                            + event.occurredAt() + ") is before validFrom " + mandate.validFrom());
        }
        if (!receivedAt.isBefore(mandate.validUntil())) {
            return Verdict.fail(MANDATE_RESPECTED,
                    "MANDATE_EXPIRED: action received at " + receivedAt + " (claimed occurredAt "
                            + event.occurredAt() + ") is at or after validUntil " + mandate.validUntil());
        }
        if (!mandate.allowedCurrencies().contains(event.currency())) {
            return Verdict.fail(MANDATE_RESPECTED,
                    "CURRENCY_NOT_ALLOWED: " + event.currency() + " not in " + mandate.allowedCurrencies());
        }
        String counterparty = normalizeId(event.counterpartyId());
        if (normalizeAll(mandate.counterpartyDenyList()).contains(counterparty)) {
            return Verdict.fail(MANDATE_RESPECTED,
                    "COUNTERPARTY_DENIED: " + event.counterpartyId() + " (normalised to " + counterparty
                            + ") is on the deny list");
        }
        if (!mandate.counterpartyAllowList().isEmpty()
                && !normalizeAll(mandate.counterpartyAllowList()).contains(counterparty)) {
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

    /** Convenience overload: treats {@code event.occurredAt()} as its own {@code receivedAt} (skew is
     *  always exactly zero, so {@code TIMESTAMP_SKEW} can never fire here, and the validity window is
     *  checked against the claimed time). Appropriate when the caller has no independently-sourced
     *  receive time of its own (tests; a pure re-check of the other sub-rules). Real ingest call sites
     *  ({@code ActaStore}) MUST use the 5-arg overload with a genuine, independently-captured
     *  {@code receivedAt} - see the MR-2/MR-3 fixes in this method's javadoc. */
    public static Verdict mandateRespected(MandateSnapshot mandate, ActionEventCore event,
                                           long cumulativeDayTotalMinorIncludingThis) {
        Instant receivedAt = event != null ? event.occurredAt() : Instant.EPOCH;
        return mandateRespected(mandate, event, cumulativeDayTotalMinorIncludingThis, receivedAt,
                DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS);
    }

    /**
     * Invariant 4: a human approval is present, IDENTIFIED, BOUND TO THIS SPECIFIC ACTION, not already
     * spent, given before the action, and inside its own validity window, when required.
     *
     * <p>FIXED 2026-09-15 (adversarial review, defect AV-1): the approval's own declared mandate
     * id/version, counterparty, amount and currency are checked against the actual action; any mismatch
     * fails as {@code APPROVAL_MISMATCH}, naming which field(s) differ.
     *
     * <p><b>FIXED 2026-09-17 (independent verification, defect AV-2 and part of AV-3).</b> Binding was
     * not enough: the SAME approval object attached to five separate, byte-identical 1,000,000 payments
     * measured {@code allPass=true} on all five, because nothing marked an approval spent. An approval
     * now needs a non-blank {@code approvalId} ({@code APPROVAL_ID_MISSING} otherwise - an unidentified
     * approval cannot be tracked as spent), a non-blank {@code approverId}
     * ({@code APPROVAL_APPROVER_UNIDENTIFIED}; beta-1 printed "approval by  at ..." for an empty approver
     * and PASSED), and the notary's own observation that the id had not been used before
     * ({@code APPROVAL_REPLAYED}).
     *
     * <p>NOT fixed here, still open: a mandate carries no APPROVER ALLOW-LIST, so any non-blank approver
     * id is accepted, and there is still no cryptographic approver signature. That is the remainder of
     * AV-3 (ranked item 18 of the 2026-09-17 verification report); it is disclosed in README Limits.
     *
     * @param approvalFirstUse the notary's own observation that this {@code approvalId} had not been
     *        witnessed before. An offline verifier cannot re-derive this, so it is recorded on the acta
     *        and covered by the signature; callers with no replay knowledge use the 3-arg overload.
     */
    public static Verdict approvalPresentWhenRequired(MandateSnapshot mandate, ActionEventCore event,
                                                      HumanApproval approvalOrNull, boolean approvalFirstUse) {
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
        if (isBlank(approvalOrNull.approvalId())) {
            return Verdict.fail(APPROVAL_VALID,
                    "APPROVAL_ID_MISSING: an approval must carry a non-blank, single-use approvalId; an "
                            + "unidentified approval cannot be tracked as spent and could be replayed");
        }
        if (isBlank(approvalOrNull.approverId())) {
            return Verdict.fail(APPROVAL_VALID,
                    "APPROVAL_APPROVER_UNIDENTIFIED: the approval names no approver");
        }
        StringBuilder mismatches = new StringBuilder();
        if (!approvalOrNull.mandateId().equals(mandate.mandateId()) || approvalOrNull.mandateVersion() != mandate.version()) {
            mismatches.append("mandate ").append(approvalOrNull.mandateId()).append(" v").append(approvalOrNull.mandateVersion())
                    .append(" != ").append(mandate.mandateId()).append(" v").append(mandate.version()).append("; ");
        }
        if (!equalIds(approvalOrNull.counterpartyId(), event.counterpartyId())) {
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
        if (!approvalFirstUse) {
            return Verdict.fail(APPROVAL_VALID,
                    "APPROVAL_REPLAYED: approval " + approvalOrNull.approvalId() + " was already used to "
                            + "authorize an earlier action; one human approval authorizes one action");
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
                "approval " + approvalOrNull.approvalId() + " by " + approvalOrNull.approverId() + " at "
                        + approvalOrNull.approvedAt() + " is present, first-use and within window");
    }

    /** Convenience overload for callers with no replay knowledge (pure unit checks). Treats the approval
     *  as a first use, so it CANNOT report {@code APPROVAL_REPLAYED}; the ingest path
     *  ({@code ActaStore}) must use the 4-arg form. */
    public static Verdict approvalPresentWhenRequired(MandateSnapshot mandate, ActionEventCore event,
                                                      HumanApproval approvalOrNull) {
        return approvalPresentWhenRequired(mandate, event, approvalOrNull, true);
    }

    /**
     * Invariant 5: when a rail confirmation exists, it must match the intent exactly (cross-rail
     * reconciliation), name a real rail transaction, and not re-use a rail transaction already spent on
     * another acta.
     *
     * <p><b>FIXED 2026-09-17 (independent verification, defects RM-2, RM-3, CC-1).</b> Beta-1 accepted
     * {@code railTransactionId = ""} and still raised the acta to evidence grade ATTESTED (an empty
     * placeholder proves nothing); two unrelated actas citing the same rail transaction both passed; and
     * a byte-identical action submitted twice produced two actas and debited the principal twice - one
     * economic action must produce one record.
     *
     * @param railTransactionFirstUse the notary's own observation that this rail transaction id had not
     *        been witnessed before; recorded on the acta and signed, because an offline verifier holding
     *        a single file cannot re-derive it.
     */
    public static Verdict railMatch(ActionEventCore event, RailConfirmation confirmationOrNull,
                                    boolean railTransactionFirstUse) {
        if (confirmationOrNull == null) {
            return Verdict.pass(RAIL_MATCH, "no rail confirmation supplied yet (evidence grade DECLARED)");
        }
        if (isBlank(confirmationOrNull.railTransactionId())) {
            return Verdict.fail(RAIL_MATCH,
                    "RAIL_TRANSACTION_ID_MISSING: a rail confirmation with a blank transaction id proves "
                            + "nothing and must not raise the evidence grade");
        }
        if (confirmationOrNull.amountMinor() != event.amountMinor()) {
            return Verdict.fail(RAIL_MATCH,
                    "RAIL_AMOUNT_MISMATCH: intent " + event.amountMinor() + " vs rail " + confirmationOrNull.amountMinor());
        }
        if (!confirmationOrNull.currency().equals(event.currency())) {
            return Verdict.fail(RAIL_MATCH,
                    "RAIL_CURRENCY_MISMATCH: intent " + event.currency() + " vs rail " + confirmationOrNull.currency());
        }
        if (!equalIds(confirmationOrNull.counterpartyId(), event.counterpartyId())) {
            return Verdict.fail(RAIL_MATCH,
                    "RAIL_COUNTERPARTY_MISMATCH: intent " + event.counterpartyId() + " vs rail " + confirmationOrNull.counterpartyId());
        }
        if (!railTransactionFirstUse) {
            return Verdict.fail(RAIL_MATCH,
                    "RAIL_TRANSACTION_REPLAYED: rail transaction " + confirmationOrNull.railTransactionId()
                            + " has already settled another acta; one rail transaction settles one action");
        }
        return Verdict.pass(RAIL_MATCH, "rail confirmation " + confirmationOrNull.railTransactionId()
                + " matches the intent and is unused (evidence grade ATTESTED)");
    }

    /** Convenience overload for callers with no replay knowledge. Treats the rail transaction as a first
     *  use, so it CANNOT report {@code RAIL_TRANSACTION_REPLAYED}. */
    public static Verdict railMatch(ActionEventCore event, RailConfirmation confirmationOrNull) {
        return railMatch(event, confirmationOrNull, true);
    }

    /**
     * Invariant 6: previous hash matches, no gap, content has not been rewritten.
     *
     * <p>Three call shapes share this one pure function:
     * <ul>
     *   <li><b>At creation</b>: nothing independent exists to compare against yet. Since 2026-09-17 the
     *       builder does NOT store this shape as a PASSED check any more - it stores an explicit
     *       {@code UNVERIFIED_AT_CREATION} marker (see {@link #chainUnverifiedAtCreation}).</li>
     *   <li><b>Offline, single acta</b> ({@code acta-verify-cli}): {@code declaredHashOrNull} IS compared
     *       against a freshly recomputed hash of the record's own content -> catches content tampering.</li>
     *   <li><b>Full chain audit</b> (server-side): {@code expectedPreviousHash} is the TRUE previous
     *       record's hash, independent of what this record claims.</li>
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

    /**
     * The CHAIN_CONTINUITY verdict a freshly-built acta carries.
     *
     * <p><b>FIXED 2026-09-17 (independent verification, finding C / defect CC-6).</b> Beta-1 baked
     * {@code chainContinuity(previousHash, previousHash, null, null)} into every stored acta - a value
     * compared to ITSELF with a null hash, which cannot fail. Measured {@code [true, true, true]} over
     * three consecutive actas: the portable receipt a counterparty receives, and everything
     * {@code GET /api/actas/{id}} returns, carried a check that had never been performed. The stored
     * verdict is now an explicit marker that says so.
     *
     * <p>It stays {@code pass=true} DELIBERATELY: flipping it to {@code pass=false} would make every
     * honest acta report {@code allPass=false}, which is a product-semantics change rather than a
     * hardening one. What changed is that its detail can no longer be READ as "the chain was checked".
     * Real chain verification happens in {@code ChainAuditor.audit} (whole log, server-side) and in
     * {@code ActaOfflineVerifier}, which recomputes and REPLACES this marker.
     */
    public static Verdict chainUnverifiedAtCreation(String previousHash) {
        return Verdict.pass(CHAIN_CONTINUITY,
                "UNVERIFIED_AT_CREATION: this record declares previousHash " + previousHash
                        + ", but at sealing time there is no independent source to check it against, so NO "
                        + "chain check was performed here. Verify the link with ChainAuditor.audit "
                        + "(server-side, whole log) or by passing the preceding acta to the offline verifier.");
    }

    private static boolean isBlank(String s) {
        return s == null || s.isBlank();
    }

    private static boolean equalIds(String a, String b) {
        String na = normalizeId(a);
        String nb = normalizeId(b);
        return na == null ? nb == null : na.equals(nb);
    }
}
