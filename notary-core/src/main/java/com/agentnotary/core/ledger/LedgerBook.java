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

    /** Posts one double-entry movement and returns the resulting {@link LedgerEffect} with pre/post
     *  balances. The composed {@code scope:idRef:currency} string remains the balance-map key, so the
     *  2026-09-17 identity change is naming only - no account identity moved. */
    public synchronized LedgerEffect post(LedgerAccountRef debitAccount, LedgerAccountRef creditAccount,
                                          long amountMinor, String currency, Instant postedAt) {
        String debitAccountId = debitAccount.accountId();
        String creditAccountId = creditAccount.accountId();
        long debitPre = balancesMinor.getOrDefault(debitAccountId, 0L);
        long creditPre = balancesMinor.getOrDefault(creditAccountId, 0L);
        long debitPost = debitPre - amountMinor;
        long creditPost = creditPre + amountMinor;
        balancesMinor.put(debitAccountId, debitPost);
        balancesMinor.put(creditAccountId, creditPost);
        postings.add(new Posting(nextSeq++, debitAccountId, creditAccountId, amountMinor, currency,
                debitPre, debitPost, creditPre, creditPost, postedAt));
        return new LedgerEffect(debitAccount, creditAccount, debitPre, debitPost, creditPre, creditPost);
    }

    /** Legacy-shaped overload taking the composed string ids (parsed through
     *  {@link LedgerAccountRef#parse}), so callers and fixtures that still hold the v2 string form do
     *  not all have to move in the same change. */
    public synchronized LedgerEffect post(String debitAccountId, String creditAccountId, long amountMinor,
                                          String currency, Instant postedAt) {
        return post(LedgerAccountRef.parse(debitAccountId), LedgerAccountRef.parse(creditAccountId),
                amountMinor, currency, postedAt);
    }

    public synchronized List<Posting> allPostings() {
        return List.copyOf(postings);
    }
}
