package com.agentnotary.core.model;

import java.time.Instant;
import java.util.Set;

/**
 * The subset of a {@link Mandate} that is embedded verbatim into every acta it governs, so that an
 * offline verifier (no access to the live mandate registry) can re-derive the six invariants purely
 * from the acta's own data (ACTA-SPEC-v0.md section 5).
 *
 * <p><b>{@code principalId} ADDED 2026-09-22 (adversarial false-PASS measurement, finding B09 - the
 * strongest finding of that run).</b> Until this field existed the snapshot said WHAT an agent could
 * spend but never WHOSE money it could spend, so nothing in a sealed acta - online or offline - bound
 * the mandate to the account the {@code ledgerEffect} actually debited. A record citing mandate
 * {@code file-p} while debiting {@code principal:someone-else:USD} verified {@code OVERALL=PASS} with
 * every hash and the signature intact. Every other limit in the system (per-transaction, per-day,
 * currency, allow/deny lists) is enforced against a mandate, so an unbound mandate made the whole
 * enforcement surface sidesteppable by naming a different principal. The binding is now checked by
 * {@link com.agentnotary.core.verifier.InvariantVerifier#mandateRespected} and fails as
 * {@code PRINCIPAL_NOT_BOUND_TO_MANDATE}.
 *
 * <p><b>{@code approverAllowList} ADDED 2026-09-22 (finding A18).</b> ACTA-SPEC section 2 says a
 * mandate carries "approval rules: which actions need a human approval AND WHO CAN GIVE IT". The
 * second half had no field, so any string in {@code approverId} was accepted - the measurement used
 * the literal {@code random-guy} and got {@code APPROVAL_VALID=PASS}. Entries are NORMALISED approver
 * identifiers (see {@code InvariantVerifier.normalizeId}). It is FAIL-CLOSED: an EMPTY list authorises
 * NOBODY, so a mandate that sets an {@code approvalRequiredThresholdMinor} without naming an approver
 * can no longer have that threshold satisfied. That is deliberate and it is NOT the
 * {@code counterpartyAllowList} convention (where empty means unrestricted): "a human must approve,
 * and I will not say which human" is not an approval rule, it is the absence of one.
 */
public record MandateSnapshot(
        String mandateId,
        int version,
        String principalId,
        long perTransactionMaxMinor,
        long perDayMaxMinor,
        Set<String> allowedCurrencies,
        Set<String> counterpartyAllowList,
        Set<String> counterpartyDenyList,
        Long approvalRequiredThresholdMinor,
        Set<String> approverAllowList,
        Instant validFrom,
        Instant validUntil,
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
        Boolean newCounterpartyRequiresApproval,
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
        Long rollingWindowSeconds,
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
        Long rollingWindowMaxMinor,
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
        Integer rollingWindowMaxCount,
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
        Long perMonthMaxMinor,
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
        String capTimeZone,
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
        Long perCounterpartyMaxMinor,
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
        String perCounterpartyPeriod,
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
        Long perCounterpartyRollingSeconds) {

    /** N6 period value (four-controls Run 4, dec-189, 2026-09-25): the calendar month of the notary receive
     *  time, read in {@code capTimeZone}. */
    public static final String PER_COUNTERPARTY_PERIOD_CALENDAR_MONTH = "CALENDAR_MONTH";

    /** N6 period value (four-controls Run 4): a rolling window of {@code perCounterpartyRollingSeconds} of
     *  notary receive time, lower edge exclusive (the N5 convention). */
    public static final String PER_COUNTERPARTY_PERIOD_ROLLING = "ROLLING";

    /** N7 "destinatario nuevo" (four-controls Run 1, dec-189, 2026-09-25): {@code true} means a first
     *  payment to a counterparty never seen under this mandate needs a human approval. {@code false} and
     *  {@code null} both mean OFF and are stored as {@code null}, so a mandate that does not use the
     *  control emits the unchanged {@code agent-notary-acta/v4} bytes (the key is omitted, never
     *  written as {@code null} or {@code false}). */
    public MandateSnapshot {
        approverAllowList = approverAllowList == null ? Set.of() : Set.copyOf(approverAllowList);
        newCounterpartyRequiresApproval = Boolean.TRUE.equals(newCounterpartyRequiresApproval) ? Boolean.TRUE : null;
    }

    /** Arity before the four controls (2026-09-25): declares no control. */
    public MandateSnapshot(String mandateId, int version, String principalId, long perTransactionMaxMinor,
                           long perDayMaxMinor, Set<String> allowedCurrencies, Set<String> counterpartyAllowList,
                           Set<String> counterpartyDenyList, Long approvalRequiredThresholdMinor,
                           Set<String> approverAllowList, Instant validFrom, Instant validUntil) {
        this(mandateId, version, principalId, perTransactionMaxMinor, perDayMaxMinor, allowedCurrencies,
                counterpartyAllowList, counterpartyDenyList, approvalRequiredThresholdMinor, approverAllowList,
                validFrom, validUntil, null);
    }

    /** Arity of four-controls Run 3 (N7 + N5 + N1, 2026-09-25): declares no per-counterparty cap (N6 off). */
    public MandateSnapshot(String mandateId, int version, String principalId, long perTransactionMaxMinor,
                           long perDayMaxMinor, Set<String> allowedCurrencies, Set<String> counterpartyAllowList,
                           Set<String> counterpartyDenyList, Long approvalRequiredThresholdMinor,
                           Set<String> approverAllowList, Instant validFrom, Instant validUntil,
                           Boolean newCounterpartyRequiresApproval, Long rollingWindowSeconds,
                           Long rollingWindowMaxMinor, Integer rollingWindowMaxCount, Long perMonthMaxMinor,
                           String capTimeZone) {
        this(mandateId, version, principalId, perTransactionMaxMinor, perDayMaxMinor, allowedCurrencies,
                counterpartyAllowList, counterpartyDenyList, approvalRequiredThresholdMinor, approverAllowList,
                validFrom, validUntil, newCounterpartyRequiresApproval, rollingWindowSeconds, rollingWindowMaxMinor,
                rollingWindowMaxCount, perMonthMaxMinor, capTimeZone, null, null, null);
    }

    /** Arity of four-controls Run 2 (N7 + N5, 2026-09-25): declares no calendar-month cap (N1 off). */
    public MandateSnapshot(String mandateId, int version, String principalId, long perTransactionMaxMinor,
                           long perDayMaxMinor, Set<String> allowedCurrencies, Set<String> counterpartyAllowList,
                           Set<String> counterpartyDenyList, Long approvalRequiredThresholdMinor,
                           Set<String> approverAllowList, Instant validFrom, Instant validUntil,
                           Boolean newCounterpartyRequiresApproval, Long rollingWindowSeconds,
                           Long rollingWindowMaxMinor, Integer rollingWindowMaxCount) {
        this(mandateId, version, principalId, perTransactionMaxMinor, perDayMaxMinor, allowedCurrencies,
                counterpartyAllowList, counterpartyDenyList, approvalRequiredThresholdMinor, approverAllowList,
                validFrom, validUntil, newCounterpartyRequiresApproval, rollingWindowSeconds, rollingWindowMaxMinor,
                rollingWindowMaxCount, null, null);
    }

    /** Arity of four-controls Run 1 (N7 only, 2026-09-25): declares no rolling window. */
    public MandateSnapshot(String mandateId, int version, String principalId, long perTransactionMaxMinor,
                           long perDayMaxMinor, Set<String> allowedCurrencies, Set<String> counterpartyAllowList,
                           Set<String> counterpartyDenyList, Long approvalRequiredThresholdMinor,
                           Set<String> approverAllowList, Instant validFrom, Instant validUntil,
                           Boolean newCounterpartyRequiresApproval) {
        this(mandateId, version, principalId, perTransactionMaxMinor, perDayMaxMinor, allowedCurrencies,
                counterpartyAllowList, counterpartyDenyList, approvalRequiredThresholdMinor, approverAllowList,
                validFrom, validUntil, newCounterpartyRequiresApproval, null, null, null);
    }

    /** {@code true} iff this snapshot declares at least one of the four-controls fields, which is what
     *  moves an acta from {@code agent-notary-acta/v4} to {@code agent-notary-acta/v5}: N7
     *  ({@code newCounterpartyRequiresApproval}, Run 1) or N5 (any rolling-window field, Run 2). Not a
     *  JSON property (not a bean-style name). */
    public boolean declaresAnyControl() {
        return newCounterpartyRequiresApproval != null || declaresRollingWindow() || declaresMonthCap()
                || declaresCounterpartyCap();
    }

    /** N5 "tope movil de velocidad" (four-controls Run 2, dec-189, 2026-09-25): {@code true} iff any of
     *  {@code rollingWindowSeconds}, {@code rollingWindowMaxMinor}, {@code rollingWindowMaxCount} is set.
     *  Registration ({@code MandateRegistry}) refuses every combination except "seconds plus at least one
     *  cap, all positive, seconds at most 31 days", so on a registered mandate this means the window is
     *  on. A breach is RECORDED as MANDATE_RESPECTED FAIL, never blocked. Not a JSON property. */
    public boolean declaresRollingWindow() {
        return rollingWindowSeconds != null || rollingWindowMaxMinor != null || rollingWindowMaxCount != null;
    }

    /** N1 "tope por periodo", calendar month only (four-controls Run 3, dec-189, 2026-09-25): {@code true} iff
     *  {@code perMonthMaxMinor} is set, or {@code capTimeZone} is set without an N6 per-counterparty cap (since
     *  Run 4 a zone may also serve a {@code CALENDAR_MONTH} per-counterparty cap on its own; before Run 4 the
     *  rule was "either field set", and it still is for every snapshot that declares no N6 cap). Registration ({@code MandateRegistry}) refuses
     *  every combination except "a positive month cap plus a {@code ZoneId}-parseable zone", so on a
     *  registered mandate this means the month cap is on. The month is the calendar month of the notary
     *  receive time in {@code capTimeZone}. A breach is RECORDED as MANDATE_RESPECTED FAIL
     *  PER_MONTH_MAX_EXCEEDED, never blocked. Not a JSON property. */
    public boolean declaresMonthCap() {
        return perMonthMaxMinor != null || (capTimeZone != null && !declaresCounterpartyCap());
    }

    /** N6 "tope acumulado por destinatario" (four-controls Run 4, dec-189, 2026-09-25): {@code true} iff any of
     *  {@code perCounterpartyMaxMinor}, {@code perCounterpartyPeriod}, {@code perCounterpartyRollingSeconds} is
     *  set. Registration ({@code MandateRegistry}) refuses every combination except "a positive cap plus an
     *  explicit period: CALENDAR_MONTH with a parseable capTimeZone, or ROLLING with 1..31 days of seconds", so
     *  on a registered mandate this means the per-counterparty cap is on. A breach is RECORDED as
     *  MANDATE_RESPECTED FAIL PER_COUNTERPARTY_MAX_EXCEEDED, never blocked. Not a JSON property. */
    public boolean declaresCounterpartyCap() {
        return perCounterpartyMaxMinor != null || perCounterpartyPeriod != null || perCounterpartyRollingSeconds != null;
    }

    /** N6: {@code true} iff the declared per-counterparty period is {@code CALENDAR_MONTH} (the acta then also
     *  records {@code counterpartyPeriodKey}). Not a JSON property. */
    public boolean declaresCounterpartyCalendarPeriod() {
        return PER_COUNTERPARTY_PERIOD_CALENDAR_MONTH.equals(perCounterpartyPeriod);
    }
}
