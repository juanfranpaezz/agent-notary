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
        long openingBalanceMinor) {
}
