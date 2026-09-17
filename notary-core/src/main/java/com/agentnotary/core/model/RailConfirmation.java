package com.agentnotary.core.model;

/**
 * The rail's own confirmation of the action, when available. Presence of a rail confirmation raises
 * the acta's evidence grade from DECLARED to ATTESTED (ACTA-SPEC-v0.md section 8; Phase 1 plan
 * introduces SIGNED once the rail's own signature on the confirmation is itself verified).
 */
public record RailConfirmation(
        String railTransactionId,
        long amountMinor,
        String currency,
        String counterpartyId) {
}
