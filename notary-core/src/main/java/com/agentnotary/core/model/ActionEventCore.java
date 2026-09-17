package com.agentnotary.core.model;

import java.time.Instant;

/**
 * One submitted economic action (ACTA-SPEC-v0.md section 3), witness mode only: the notary is told
 * about the action after the fact, it never blocks the rail.
 */
public record ActionEventCore(
        String actionType,
        String counterpartyId,
        long amountMinor,
        String currency,
        String railReference,
        String agentIntentHash,
        Instant occurredAt) {
}
