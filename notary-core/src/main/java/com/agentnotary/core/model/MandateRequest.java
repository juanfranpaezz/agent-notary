package com.agentnotary.core.model;

import java.time.Instant;
import java.util.Set;

/**
 * The inbound request shape to register or amend a mandate (ACTA-SPEC-v0.md section 2).
 *
 * <p>{@code validFrom} may be {@code null}, meaning "effective at the instant this request is
 * processed" - the registration instant for {@code register}, the amendment instant for {@code amend}
 * (open item O7, 2026-09-17). That is the only way a caller can express "effective now" without racing
 * the server's clock: any instant a client computes locally is already in the past by the time the
 * server reads it, and {@code amend} refuses a {@code validFrom} earlier than the amendment instant.
 */
public record MandateRequest(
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

    /** Arity before the four controls (2026-09-25): declares no control ({@code null} = N7 off). */
    public MandateRequest(String principalId, String agentId, Instant validFrom, Instant validUntil,
                          long perTransactionMaxMinor, long perDayMaxMinor, Set<String> allowedCurrencies,
                          Set<String> counterpartyAllowList, Set<String> counterpartyDenyList,
                          Long approvalRequiredThresholdMinor, Set<String> approverAllowList,
                          long openingBalanceMinor) {
        this(principalId, agentId, validFrom, validUntil, perTransactionMaxMinor, perDayMaxMinor,
                allowedCurrencies, counterpartyAllowList, counterpartyDenyList, approvalRequiredThresholdMinor,
                approverAllowList, openingBalanceMinor, null);
    }

    /** Arity of four-controls Run 3 (N7 + N5 + N1, 2026-09-25): declares no per-counterparty cap (N6 off). */
    public MandateRequest(String principalId, String agentId, Instant validFrom, Instant validUntil,
                          long perTransactionMaxMinor, long perDayMaxMinor, Set<String> allowedCurrencies,
                          Set<String> counterpartyAllowList, Set<String> counterpartyDenyList,
                          Long approvalRequiredThresholdMinor, Set<String> approverAllowList,
                          long openingBalanceMinor, Boolean newCounterpartyRequiresApproval,
                          Long rollingWindowSeconds, Long rollingWindowMaxMinor, Integer rollingWindowMaxCount,
                          Long perMonthMaxMinor, String capTimeZone) {
        this(principalId, agentId, validFrom, validUntil, perTransactionMaxMinor, perDayMaxMinor,
                allowedCurrencies, counterpartyAllowList, counterpartyDenyList, approvalRequiredThresholdMinor,
                approverAllowList, openingBalanceMinor, newCounterpartyRequiresApproval, rollingWindowSeconds,
                rollingWindowMaxMinor, rollingWindowMaxCount, perMonthMaxMinor, capTimeZone, null, null, null);
    }

    /** Arity of four-controls Run 2 (N7 + N5, 2026-09-25): declares no calendar-month cap (N1 off). */
    public MandateRequest(String principalId, String agentId, Instant validFrom, Instant validUntil,
                          long perTransactionMaxMinor, long perDayMaxMinor, Set<String> allowedCurrencies,
                          Set<String> counterpartyAllowList, Set<String> counterpartyDenyList,
                          Long approvalRequiredThresholdMinor, Set<String> approverAllowList,
                          long openingBalanceMinor, Boolean newCounterpartyRequiresApproval,
                          Long rollingWindowSeconds, Long rollingWindowMaxMinor, Integer rollingWindowMaxCount) {
        this(principalId, agentId, validFrom, validUntil, perTransactionMaxMinor, perDayMaxMinor,
                allowedCurrencies, counterpartyAllowList, counterpartyDenyList, approvalRequiredThresholdMinor,
                approverAllowList, openingBalanceMinor, newCounterpartyRequiresApproval, rollingWindowSeconds,
                rollingWindowMaxMinor, rollingWindowMaxCount, null, null);
    }

    /** Arity of four-controls Run 1 (N7 only, 2026-09-25): declares no rolling window (N5 off). */
    public MandateRequest(String principalId, String agentId, Instant validFrom, Instant validUntil,
                          long perTransactionMaxMinor, long perDayMaxMinor, Set<String> allowedCurrencies,
                          Set<String> counterpartyAllowList, Set<String> counterpartyDenyList,
                          Long approvalRequiredThresholdMinor, Set<String> approverAllowList,
                          long openingBalanceMinor, Boolean newCounterpartyRequiresApproval) {
        this(principalId, agentId, validFrom, validUntil, perTransactionMaxMinor, perDayMaxMinor,
                allowedCurrencies, counterpartyAllowList, counterpartyDenyList, approvalRequiredThresholdMinor,
                approverAllowList, openingBalanceMinor, newCounterpartyRequiresApproval, null, null, null);
    }

    /** Legacy arity (2026-09-22), kept so every caller and fixture written before the approver
     *  allow-list existed keeps compiling. It registers an EMPTY allow-list, which authorises NOBODY:
     *  if such a mandate also sets an {@code approvalRequiredThresholdMinor}, no approval can satisfy
     *  it and the action fails {@code APPROVAL_APPROVER_NOT_AUTHORIZED}. That is the fail-closed
     *  direction on purpose - see {@code MandateSnapshot}. */
    public MandateRequest(String principalId, String agentId, Instant validFrom, Instant validUntil,
                          long perTransactionMaxMinor, long perDayMaxMinor, Set<String> allowedCurrencies,
                          Set<String> counterpartyAllowList, Set<String> counterpartyDenyList,
                          Long approvalRequiredThresholdMinor, long openingBalanceMinor) {
        this(principalId, agentId, validFrom, validUntil, perTransactionMaxMinor, perDayMaxMinor,
                allowedCurrencies, counterpartyAllowList, counterpartyDenyList,
                approvalRequiredThresholdMinor, Set.of(), openingBalanceMinor);
    }
}
