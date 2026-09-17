package com.agentnotary.core.ledger;

/** The debit/credit account ids and pre/post balances produced by posting one action, embedded in its acta. */
public record LedgerEffect(
        String debitAccountId,
        String creditAccountId,
        long debitPreBalanceMinor,
        long debitPostBalanceMinor,
        long creditPreBalanceMinor,
        long creditPostBalanceMinor) {

    public long debitTotalMinor() {
        // A debit DECREASES the balance; the amount that moved is the drop, always reported positive so
        // it is directly comparable to creditTotalMinor() for the money-conservation invariant.
        return debitPreBalanceMinor - debitPostBalanceMinor;
    }

    public long creditTotalMinor() {
        return creditPostBalanceMinor - creditPreBalanceMinor;
    }
}
