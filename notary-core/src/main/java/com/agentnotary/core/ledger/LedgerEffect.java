package com.agentnotary.core.ledger;

/**
 * The debit/credit account identities and pre/post balances produced by posting one action, embedded in
 * its acta.
 *
 * <p><b>CHANGED 2026-09-17 (PRIVACY-DESIGN-v0 change A5 / ACTION A6, acta format v3).</b> The two
 * account identities are now {@link LedgerAccountRef} records ({@code scope}, {@code idRef},
 * {@code currency}) instead of opaque joined strings, so the principal's identity is a NAMED FIELD that
 * a privacy check can enumerate rather than a substring it has to go looking for. The composed string
 * form is still available as {@link #debitAccountId()} / {@link #creditAccountId()}, which is what the
 * ledger keys by and what an acta displays, so no reader loses anything.
 */
public record LedgerEffect(
        LedgerAccountRef debitAccountRef,
        LedgerAccountRef creditAccountRef,
        long debitPreBalanceMinor,
        long debitPostBalanceMinor,
        long creditPreBalanceMinor,
        long creditPostBalanceMinor) {

    /** Legacy-shaped factory: takes the composed {@code scope:idRef:currency} strings and parses them.
     *  Kept so a caller that still holds the v2 string form does not have to be rewritten. */
    public static LedgerEffect ofComposedIds(String debitAccountId, String creditAccountId,
                                             long debitPreBalanceMinor, long debitPostBalanceMinor,
                                             long creditPreBalanceMinor, long creditPostBalanceMinor) {
        return new LedgerEffect(LedgerAccountRef.parse(debitAccountId), LedgerAccountRef.parse(creditAccountId),
                debitPreBalanceMinor, debitPostBalanceMinor, creditPreBalanceMinor, creditPostBalanceMinor);
    }

    public String debitAccountId() {
        return debitAccountRef.accountId();
    }

    public String creditAccountId() {
        return creditAccountRef.accountId();
    }

    public long debitTotalMinor() {
        // A debit DECREASES the balance; the amount that moved is the drop, always reported positive so
        // it is directly comparable to creditTotalMinor() for the money-conservation invariant.
        return debitPreBalanceMinor - debitPostBalanceMinor;
    }

    public long creditTotalMinor() {
        return creditPostBalanceMinor - creditPreBalanceMinor;
    }
}
