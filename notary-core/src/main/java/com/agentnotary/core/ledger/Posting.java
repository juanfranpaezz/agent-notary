package com.agentnotary.core.ledger;

import java.time.Instant;

/**
 * One append-only double-entry posting: a debit and a credit for the same amount, in integer minor
 * units, with the pre- and post-balance of each affected account recorded at posting time
 * (ACTA-SPEC-v0.md section 3). Never mutated after creation; a correction is a new reversing posting.
 */
public record Posting(
        long seq,
        String debitAccountId,
        String creditAccountId,
        long amountMinor,
        String currency,
        long debitPreBalanceMinor,
        long debitPostBalanceMinor,
        long creditPreBalanceMinor,
        long creditPostBalanceMinor,
        Instant postedAt) {
}
