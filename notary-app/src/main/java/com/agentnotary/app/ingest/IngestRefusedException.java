package com.agentnotary.app.ingest;

/**
 * An ingest the notary refuses to WITNESS AT ALL, as distinct from an action it witnesses and then FAILS.
 *
 * <p>The distinction matters and is deliberate. Witness mode (ACTA-SPEC-v0.md section 6) says the notary
 * never refuses an action because a RULE would fail: the ledger records what happened and the acta's
 * verdicts say whether it was allowed. That contract is untouched. This exception is for inputs that are
 * not a well-formed action in the first place - a missing currency, a counterparty id that is actually a
 * card number - where emitting a signed acta would either be meaningless or would seal data into a
 * permanent chain that must never hold it. Nothing is posted to the ledger and no acta is produced.
 *
 * <p><b>{@code httpStatus} added 2026-09-19 (finding N4 of the 2026-09-17 21:45 verification).</b> Every
 * refusal was a {@code 400}. A {@code clientActionRef} re-used with DIFFERENT action content is not a
 * malformed request but a CONFLICT with an action already witnessed under that key, and the idempotency
 * convention for that case is {@code 409}. The two-argument constructor keeps {@code 400} for every
 * existing caller; only the caller that means something else says so.
 *
 * @param code a value-free token, the same shape as a verdict code, so a client can branch on it.
 */
public class IngestRefusedException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    /** The status every refusal carried until 2026-09-19, and still the default. */
    public static final int DEFAULT_HTTP_STATUS = 400;

    private final String code;
    private final int httpStatus;

    public IngestRefusedException(String code, String message) {
        this(code, message, DEFAULT_HTTP_STATUS);
    }

    public IngestRefusedException(String code, String message, int httpStatus) {
        super(message);
        this.code = code;
        this.httpStatus = httpStatus;
    }

    public String code() {
        return code;
    }

    /** The HTTP status the controller answers with: {@value #DEFAULT_HTTP_STATUS} unless the refusal
     *  named another (409 for a re-used {@code clientActionRef}). */
    public int httpStatus() {
        return httpStatus;
    }
}
