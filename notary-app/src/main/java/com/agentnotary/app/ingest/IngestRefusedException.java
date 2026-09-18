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
 * @param code a value-free token, the same shape as a verdict code, so a client can branch on it.
 */
public class IngestRefusedException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    private final String code;

    public IngestRefusedException(String code, String message) {
        super(message);
        this.code = code;
    }

    public String code() {
        return code;
    }
}
