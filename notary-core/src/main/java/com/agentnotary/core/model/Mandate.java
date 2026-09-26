package com.agentnotary.core.model;

import java.time.Instant;
import java.util.Set;

/**
 * A registered mandate: the authorization scope an agent operates under, on behalf of a principal.
 * Immutable. A change creates a new {@link #version()} linked via {@link #previousVersion()}; the old
 * version is never mutated or deleted (ACTA-SPEC-v0.md section 2).
 *
 * <p>{@code openingBalanceMinor} seeds the beta-1 shadow ledger used for the "no overdraft" invariant.
 * This is a beta-1 simplification: the notary does not hold funds and does not sync real rail balances
 * yet, so a starting balance is accepted at registration time rather than fetched live. See README limits.
 */
public record Mandate(
        String mandateId,
        int version,
        Integer previousVersion,
        String principalId,
        String agentId,
        Instant validFrom,
        Instant validUntil,
        long perTransactionMaxMinor,
        long perDayMaxMinor,
        Set<String> allowedCurrencies,
        Set<String> counterpartyAllowList,
        Set<String> counterpartyDenyList,
        Long approvalRequiredThresholdMinor,
        Set<String> approverAllowList,
        long openingBalanceMinor,
        Instant createdAt,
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

    /** N7 (four-controls Run 1): {@code false} is stored as {@code null} (OFF), see MandateSnapshot. */
    public Mandate {
        newCounterpartyRequiresApproval = Boolean.TRUE.equals(newCounterpartyRequiresApproval) ? Boolean.TRUE : null;
    }

    /** Arity before the four controls (2026-09-25): declares no control. */
    public Mandate(String mandateId, int version, Integer previousVersion, String principalId, String agentId,
                   Instant validFrom, Instant validUntil, long perTransactionMaxMinor, long perDayMaxMinor,
                   Set<String> allowedCurrencies, Set<String> counterpartyAllowList,
                   Set<String> counterpartyDenyList, Long approvalRequiredThresholdMinor,
                   Set<String> approverAllowList, long openingBalanceMinor, Instant createdAt) {
        this(mandateId, version, previousVersion, principalId, agentId, validFrom, validUntil,
                perTransactionMaxMinor, perDayMaxMinor, allowedCurrencies, counterpartyAllowList,
                counterpartyDenyList, approvalRequiredThresholdMinor, approverAllowList, openingBalanceMinor,
                createdAt, null);
    }

    /** Arity of four-controls Run 3 (N7 + N5 + N1, 2026-09-25): declares no per-counterparty cap (N6 off). */
    public Mandate(String mandateId, int version, Integer previousVersion, String principalId, String agentId,
                   Instant validFrom, Instant validUntil, long perTransactionMaxMinor, long perDayMaxMinor,
                   Set<String> allowedCurrencies, Set<String> counterpartyAllowList,
                   Set<String> counterpartyDenyList, Long approvalRequiredThresholdMinor,
                   Set<String> approverAllowList, long openingBalanceMinor, Instant createdAt,
                   Boolean newCounterpartyRequiresApproval, Long rollingWindowSeconds, Long rollingWindowMaxMinor,
                   Integer rollingWindowMaxCount, Long perMonthMaxMinor, String capTimeZone) {
        this(mandateId, version, previousVersion, principalId, agentId, validFrom, validUntil,
                perTransactionMaxMinor, perDayMaxMinor, allowedCurrencies, counterpartyAllowList,
                counterpartyDenyList, approvalRequiredThresholdMinor, approverAllowList, openingBalanceMinor,
                createdAt, newCounterpartyRequiresApproval, rollingWindowSeconds, rollingWindowMaxMinor,
                rollingWindowMaxCount, perMonthMaxMinor, capTimeZone, null, null, null);
    }

    /** Arity of four-controls Run 2 (N7 + N5, 2026-09-25): declares no calendar-month cap (N1 off). */
    public Mandate(String mandateId, int version, Integer previousVersion, String principalId, String agentId,
                   Instant validFrom, Instant validUntil, long perTransactionMaxMinor, long perDayMaxMinor,
                   Set<String> allowedCurrencies, Set<String> counterpartyAllowList,
                   Set<String> counterpartyDenyList, Long approvalRequiredThresholdMinor,
                   Set<String> approverAllowList, long openingBalanceMinor, Instant createdAt,
                   Boolean newCounterpartyRequiresApproval, Long rollingWindowSeconds, Long rollingWindowMaxMinor,
                   Integer rollingWindowMaxCount) {
        this(mandateId, version, previousVersion, principalId, agentId, validFrom, validUntil,
                perTransactionMaxMinor, perDayMaxMinor, allowedCurrencies, counterpartyAllowList,
                counterpartyDenyList, approvalRequiredThresholdMinor, approverAllowList, openingBalanceMinor,
                createdAt, newCounterpartyRequiresApproval, rollingWindowSeconds, rollingWindowMaxMinor,
                rollingWindowMaxCount, null, null);
    }

    /** Arity of four-controls Run 1 (N7 only, 2026-09-25): declares no rolling window. */
    public Mandate(String mandateId, int version, Integer previousVersion, String principalId, String agentId,
                   Instant validFrom, Instant validUntil, long perTransactionMaxMinor, long perDayMaxMinor,
                   Set<String> allowedCurrencies, Set<String> counterpartyAllowList,
                   Set<String> counterpartyDenyList, Long approvalRequiredThresholdMinor,
                   Set<String> approverAllowList, long openingBalanceMinor, Instant createdAt,
                   Boolean newCounterpartyRequiresApproval) {
        this(mandateId, version, previousVersion, principalId, agentId, validFrom, validUntil,
                perTransactionMaxMinor, perDayMaxMinor, allowedCurrencies, counterpartyAllowList,
                counterpartyDenyList, approvalRequiredThresholdMinor, approverAllowList, openingBalanceMinor,
                createdAt, newCounterpartyRequiresApproval, null, null, null);
    }

    /** Legacy arity (no {@code approverAllowList}), kept so callers and fixtures written before
     *  2026-09-22 keep compiling. It registers an EMPTY approver allow-list, which authorises NOBODY:
     *  a mandate built this way cannot satisfy its own {@code approvalRequiredThresholdMinor}. */
    public Mandate(String mandateId, int version, Integer previousVersion, String principalId, String agentId,
                   Instant validFrom, Instant validUntil, long perTransactionMaxMinor, long perDayMaxMinor,
                   Set<String> allowedCurrencies, Set<String> counterpartyAllowList,
                   Set<String> counterpartyDenyList, Long approvalRequiredThresholdMinor,
                   long openingBalanceMinor, Instant createdAt) {
        this(mandateId, version, previousVersion, principalId, agentId, validFrom, validUntil,
                perTransactionMaxMinor, perDayMaxMinor, allowedCurrencies, counterpartyAllowList,
                counterpartyDenyList, approvalRequiredThresholdMinor, Set.of(), openingBalanceMinor, createdAt);
    }

    public MandateSnapshot snapshot() {
        return new MandateSnapshot(mandateId, version, principalId, perTransactionMaxMinor, perDayMaxMinor,
                allowedCurrencies, counterpartyAllowList, counterpartyDenyList,
                approvalRequiredThresholdMinor, approverAllowList, validFrom, validUntil,
                newCounterpartyRequiresApproval, rollingWindowSeconds, rollingWindowMaxMinor, rollingWindowMaxCount,
                perMonthMaxMinor, capTimeZone, perCounterpartyMaxMinor, perCounterpartyPeriod,
                perCounterpartyRollingSeconds);
    }
}
