package com.agentnotary.core.model;

import java.time.Instant;

/**
 * A human approval attached to an action.
 *
 * <p>FIXED 2026-09-15 (adversarial review, defect AV-1): an approval now carries WHICH action it was
 * actually issued for (mandate id/version, counterparty, amount, currency), and
 * {@link com.agentnotary.core.verifier.InvariantVerifier#approvalPresentWhenRequired} checks the
 * approval against the actual action's fields, not just its presence and timing. Before this fix, an
 * approval genuinely obtained for one action could be reused verbatim to authorize a completely
 * different one (different counterparty, larger amount) and would wrongly pass.
 *
 * <p>Beta-1 limit (unchanged): this checks the DECLARED binding fields and the validity window; it
 * does not verify a cryptographic signature from the approver — there isn't one yet.
 */
public record HumanApproval(
        String approverId,
        Instant approvedAt,
        Instant validUntil,
        String mandateId,
        int mandateVersion,
        String counterpartyId,
        long amountMinor,
        String currency) {
}
