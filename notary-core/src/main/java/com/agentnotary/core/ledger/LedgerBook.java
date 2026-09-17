package com.agentnotary.core.ledger;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * An in-memory, append-only double-entry ledger (beta-1: no persistence — see README "Limits";
 * Phase 1 adds Postgres behind the same {@code post} contract, so the call sites do not change).
 *
 * <p>Witness-mode design choice: {@link #post} always records what the rail is reported to have done.
 * It does NOT block on the verifier's verdict — gate mode (blocking before the rail acts) is Phase 3.
 * A witnessed action that violates the mandate still gets posted; the acta says FAIL and names the rule.
 */
public final class LedgerBook {

    private final Map<String, Long> balancesMinor = new ConcurrentHashMap<>();
    private final List<Posting> postings = new ArrayList<>();
    private long nextSeq = 1;

    /** Opens an account with a starting balance if it does not already exist (idempotent). Beta-1 shadow
     *  funding seed — see {@link com.agentnotary.core.model.Mandate} javadoc. */
    public synchronized void openIfAbsent(String accountId, long openingBalanceMinor) {
        balancesMinor.putIfAbsent(accountId, openingBalanceMinor);
    }

    public long balanceOf(String accountId) {
        return balancesMinor.getOrDefault(accountId, 0L);
    }

    /** Posts one double-entry movement and returns the resulting {@link LedgerEffect} with pre/post balances. */
    public synchronized LedgerEffect post(String debitAccountId, String creditAccountId, long amountMinor,
                                          String currency, Instant postedAt) {
        long debitPre = balancesMinor.getOrDefault(debitAccountId, 0L);
        long creditPre = balancesMinor.getOrDefault(creditAccountId, 0L);
        long debitPost = debitPre - amountMinor;
        long creditPost = creditPre + amountMinor;
        balancesMinor.put(debitAccountId, debitPost);
        balancesMinor.put(creditAccountId, creditPost);
        postings.add(new Posting(nextSeq++, debitAccountId, creditAccountId, amountMinor, currency,
                debitPre, debitPost, creditPre, creditPost, postedAt));
        return new LedgerEffect(debitAccountId, creditAccountId, debitPre, debitPost, creditPre, creditPost);
    }

    public synchronized List<Posting> allPostings() {
        return List.copyOf(postings);
    }
}
