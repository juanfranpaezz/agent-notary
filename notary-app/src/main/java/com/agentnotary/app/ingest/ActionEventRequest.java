package com.agentnotary.app.ingest;

import java.time.Instant;

/**
 * The HTTP-facing shape of a submitted action event (ACTA-SPEC-v0.md section 3). Witness mode only.
 *
 * <p><b>{@code clientActionRef} added 2026-09-17 20:25</b> (SDK/MCP interface finding). It is the
 * client's OWN idempotency key for this action. Without it, a retried {@code POST /api/actions} - the
 * single most likely thing to happen to any HTTP client on a timeout - produced a SECOND acta and a
 * SECOND debit, because the only idempotency key the notary had was the rail transaction id, which an
 * action that has not settled yet does not have. With it, a repeat of the same
 * (principal, {@code clientActionRef}) returns the ORIGINAL acta and performs no ledger effect and no
 * day-bucket increment. It is optional, and it is inside the signed facts, because it is what decides
 * whether two submissions are the same action.
 */
public record ActionEventRequest(
        String mandateId,
        int mandateVersion,
        String actionType,
        String counterpartyId,
        long amountMinor,
        String currency,
        String railReference,
        String agentIntentHash,
        Instant occurredAt,
        Instant railTimestamp,
        RailConfirmationRequest railConfirmation,
        HumanApprovalRequest humanApproval,
        String clientActionRef,
        // P3-F-2: omitted when null, so every non-refusal request body keeps its exact pre-P3-F-2 JSON shape
        // (fidez-action-event-request.schema.json is additionalProperties=false; EmittedActaSchemaLiveConformanceTest).
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
        RefusalRequest refusal) {

    /** The pre-P3-F shape (no refusal facts), so existing callers and fixtures keep compiling with their exact
     *  previous behaviour. */
    public ActionEventRequest(String mandateId, int mandateVersion, String actionType, String counterpartyId,
                              long amountMinor, String currency, String railReference, String agentIntentHash,
                              Instant occurredAt, Instant railTimestamp,
                              RailConfirmationRequest railConfirmation, HumanApprovalRequest humanApproval,
                              String clientActionRef) {
        this(mandateId, mandateVersion, actionType, counterpartyId, amountMinor, currency, railReference,
                agentIntentHash, occurredAt, railTimestamp, railConfirmation, humanApproval, clientActionRef, null);
    }

    /** P3-F-2 refusal receipts (2026-10-06): what the agent refused to do. Sent only with {@code actionType}
     *  "refusal" and {@code amountMinor} 0; {@code ActaStore} refuses facts that are not a well-formed refusal
     *  ({@code RefusalFacts.isRefusal}) with a 400 before anything is posted. No money moves for a refusal. */
    public record RefusalRequest(String code, long attemptedAmountMinor, String attemptedAsset, String ledgerEventRef) {

        public com.agentnotary.core.model.RefusalFacts toFacts() {
            return new com.agentnotary.core.model.RefusalFacts(code, attemptedAmountMinor, attemptedAsset, ledgerEventRef);
        }
    }

    /** Convenience constructor for the pre-{@code clientActionRef} shape (no idempotency key supplied),
     *  so existing callers and fixtures keep compiling with their exact previous behaviour. */
    public ActionEventRequest(String mandateId, int mandateVersion, String actionType, String counterpartyId,
                              long amountMinor, String currency, String railReference, String agentIntentHash,
                              Instant occurredAt, Instant railTimestamp,
                              RailConfirmationRequest railConfirmation, HumanApprovalRequest humanApproval) {
        this(mandateId, mandateVersion, actionType, counterpartyId, amountMinor, currency, railReference,
                agentIntentHash, occurredAt, railTimestamp, railConfirmation, humanApproval, null);
    }

    public record RailConfirmationRequest(String railTransactionId, long amountMinor, String currency, String counterpartyId) {
    }

    /**
     * FIXED 2026-09-15 (adversarial review, defect AV-1): an approval must declare WHICH action it was
     * actually issued for (mandateId/mandateVersion/counterpartyId/amountMinor/currency), independent of
     * whatever the top-level {@link ActionEventRequest} fields say — {@code ActaStore} compares the two,
     * so an approval genuinely obtained for a different action fails {@code APPROVAL_MISMATCH} instead
     * of being silently trusted just because it is PRESENT.
     *
     * <p>HARDENED 2026-09-17 (independent verification, defect AV-2): an approval must now also carry a
     * non-blank, SINGLE-USE {@code approvalId}. The notary refuses a second action that presents an
     * approval id it has already witnessed ({@code APPROVAL_REPLAYED}); beta-1 let one approval object
     * authorise five separate 1,000,000 payments.
     */
    public record HumanApprovalRequest(String approvalId, String approverId, Instant approvedAt, Instant validUntil,
                                       String mandateId, int mandateVersion, String counterpartyId,
                                       long amountMinor, String currency, String approvalSignature) {

        /** Legacy arity (no signature), kept so callers written before 2026-09-22 keep compiling. A
         *  null signature FAILS {@code APPROVAL_SIGNATURE_MISSING} whenever the mandate requires an
         *  approval at all. */
        public HumanApprovalRequest(String approvalId, String approverId, Instant approvedAt,
                                    Instant validUntil, String mandateId, int mandateVersion,
                                    String counterpartyId, long amountMinor, String currency) {
            this(approvalId, approverId, approvedAt, validUntil, mandateId, mandateVersion, counterpartyId,
                    amountMinor, currency, null);
        }
    }
}
