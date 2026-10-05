package com.agentnotary.core.model;

/**
 * P3-F refusal receipts (hackathon plan v6, 2026-10-05): what an agent REFUSED to do. Carried only by an acta
 * whose {@code event.actionType} is {@link #ACTION_TYPE}, which is always {@code agent-notary-acta/v5}, inside the
 * signed facts tail ({@code ActaCanonical.V5_REFUSAL_TAIL_TAG}). No money moves for a refusal: the event's
 * {@code amountMinor} is 0 and the attempted amount and asset live here.
 */
public record RefusalFacts(String code, long attemptedAmountMinor, String attemptedAsset, String ledgerEventRef) {

    /** The {@code actionType} of a refusal event. */
    public static final String ACTION_TYPE = "refusal";

    /** True iff the event is a well-formed refusal: actionType "refusal", amountMinor 0, refusal facts present, an
     *  attempted amount of at least 1, and a non-null, non-empty code, attemptedAsset and ledgerEventRef (verifier
     *  AMEND 80 F-B, 2026-10-05: exactly the acta schema's {@code minLength: 1}, so Java neither mints nor verifies a
     *  receipt the schema rejects). Shared by the builder, the format gate and the mandate rule. */
    public static boolean isRefusal(ActionEventCore event, RefusalFacts refusalOrNull) {
        return event != null && ACTION_TYPE.equals(event.actionType()) && refusalOrNull != null
                && event.amountMinor() == 0 && refusalOrNull.attemptedAmountMinor() >= 1
                && nonEmpty(refusalOrNull.code()) && nonEmpty(refusalOrNull.attemptedAsset())
                && nonEmpty(refusalOrNull.ledgerEventRef());
    }

    private static boolean nonEmpty(String value) {
        return value != null && !value.isEmpty();
    }
}
