package com.agentnotary.core.model;

import java.time.Instant;
import java.util.Set;

/**
 * The subset of a {@link Mandate} that is embedded verbatim into every acta it governs, so that an
 * offline verifier (no access to the live mandate registry) can re-derive the six invariants purely
 * from the acta's own data (ACTA-SPEC-v0.md section 5).
 */
public record MandateSnapshot(
        String mandateId,
        int version,
        long perTransactionMaxMinor,
        long perDayMaxMinor,
        Set<String> allowedCurrencies,
        Set<String> counterpartyAllowList,
        Set<String> counterpartyDenyList,
        Long approvalRequiredThresholdMinor,
        Instant validFrom,
        Instant validUntil) {
}
