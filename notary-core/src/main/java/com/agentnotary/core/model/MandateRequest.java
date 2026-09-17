package com.agentnotary.core.model;

import java.time.Instant;
import java.util.Set;

/** The inbound request shape to register or amend a mandate (ACTA-SPEC-v0.md section 2). */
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
        long openingBalanceMinor) {
}
