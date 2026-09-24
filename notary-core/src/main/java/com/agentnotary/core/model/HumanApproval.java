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
 * <p>HARDENED 2026-09-17 (independent verification 2026-09-17, defect AV-2): an approval now also
 * carries a mandatory, SINGLE-USE {@code approvalId}. Binding an approval to an action (AV-1) does NOT
 * stop the SAME approval being attached to a SECOND, byte-identical action - measured on beta-1, one
 * approval object authorised five separate 1,000,000 payments. The notary records which approval ids it
 * has already witnessed and refuses a second use ({@code APPROVAL_REPLAYED}); a blank id is refused
 * outright ({@code APPROVAL_ID_MISSING}), because an unidentified approval cannot be tracked as spent.
 *
 * <p>Beta-1 limit (unchanged): this checks the DECLARED binding fields and the validity window; it
 * does not verify a cryptographic signature from the approver - there isn't one yet. A single-use id
 * therefore stops verbatim REPLAY, not FORGERY: whoever can mint an approval can mint a fresh id too.
 */
public record HumanApproval(
        String approvalId,
        String approverId,
        Instant approvedAt,
        Instant validUntil,
        String mandateId,
        int mandateVersion,
        String counterpartyId,
        long amountMinor,
        String currency,
        String approvalSignatureBase64) {

    /** Legacy arity (no signature), kept so callers written before 2026-09-22 keep compiling. The
     *  signature is {@code null}, which FAILS {@code APPROVAL_SIGNATURE_MISSING} whenever the mandate
     *  actually requires an approval. */
    public HumanApproval(String approvalId, String approverId, Instant approvedAt, Instant validUntil,
                         String mandateId, int mandateVersion, String counterpartyId, long amountMinor,
                         String currency) {
        this(approvalId, approverId, approvedAt, validUntil, mandateId, mandateVersion, counterpartyId,
                amountMinor, currency, null);
    }
}
