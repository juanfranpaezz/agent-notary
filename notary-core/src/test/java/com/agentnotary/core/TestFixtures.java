package com.agentnotary.core;

import com.agentnotary.core.ledger.LedgerEffect;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.MandateSnapshot;
import java.time.Instant;
import java.util.Set;

/** Shared fixtures for notary-core tests. */
public final class TestFixtures {

    public static final Instant NOW = Instant.parse("2026-09-15T12:00:00Z");
    public static final Instant MANDATE_FROM = Instant.parse("2026-09-01T00:00:00Z");
    public static final Instant MANDATE_UNTIL = Instant.parse("2026-12-31T23:59:59Z");

    private TestFixtures() {
    }

    public static MandateSnapshot mandate(long perTxMax, long perDayMax) {
        return mandate(perTxMax, perDayMax, Set.of("USD"), Set.of(), Set.of("blocked-vendor"), null,
                MANDATE_FROM, MANDATE_UNTIL);
    }

    public static MandateSnapshot mandate(long perTxMax, long perDayMax, Set<String> currencies,
                                          Set<String> allowList, Set<String> denyList, Long approvalThresholdMinor,
                                          Instant validFrom, Instant validUntil) {
        return new MandateSnapshot("mandate-test", 1, perTxMax, perDayMax, currencies, allowList, denyList,
                approvalThresholdMinor, validFrom, validUntil);
    }

    public static ActionEventCore event(String counterpartyId, long amountMinor, String currency, Instant occurredAt) {
        return new ActionEventCore("pay", counterpartyId, amountMinor, currency, "rail-ref-1", "intent-hash-abc", occurredAt);
    }

    public static ActionEventCore event(long amountMinor) {
        return event("vendor-a", amountMinor, "USD", NOW);
    }

    public static LedgerEffect ledgerEffect(long debitPreBalanceMinor, long amountMinor) {
        // v3 (2026-09-17): LedgerEffect carries LedgerAccountRef fields instead of joined strings. Same
        // two account identities, same four balances, expressed through the legacy-shaped factory.
        return LedgerEffect.ofComposedIds("principal:acme:USD", "counterparty:vendor-a:USD",
                debitPreBalanceMinor, debitPreBalanceMinor - amountMinor, 0L, amountMinor);
    }
}
