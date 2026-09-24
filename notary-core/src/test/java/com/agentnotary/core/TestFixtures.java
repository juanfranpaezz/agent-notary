package com.agentnotary.core;

import com.agentnotary.core.ledger.LedgerEffect;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.HumanApproval;
import com.agentnotary.core.model.MandateSnapshot;
import java.time.Instant;
import java.util.Set;

/** Shared fixtures for notary-core tests. */
public final class TestFixtures {

    /** The approver identities these fixtures authorise. Added 2026-09-22 with the mandate approver
     *  allow-list (finding A18): the allow-list is FAIL-CLOSED, so a fixture mandate that sets an
     *  approval threshold has to name who may satisfy it or no approval test can exercise anything
     *  past the first rule. */
    public static final Set<String> FIXTURE_APPROVERS =
            Set.of("approver-1", "approver-2", "cfo-1", "cfo-jane", "cfo@acme", "jane.doe@example.com");

    /** A non-blank placeholder approval signature. This build checks that a signature is PRESENT, not
     *  that it verifies - there is no approver key registry yet - so a fixture only has to be non-blank.
     *  It is NOT a credential and it is not secret. */
    public static final String FIXTURE_APPROVAL_SIGNATURE = "fixture-approval-signature-not-a-credential";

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
        return new MandateSnapshot("mandate-test", 1, "acme", perTxMax, perDayMax, currencies, allowList, denyList,
                approvalThresholdMinor, FIXTURE_APPROVERS, validFrom, validUntil);
    }

    /** The pre-2026-09-22 {@link HumanApproval} arity, with a non-blank signature attached. Call sites
     *  that used {@code new HumanApproval(...)} were rewritten to this so they keep asserting exactly
     *  what they asserted before instead of all failing on the new signature rule first. */
    public static HumanApproval signedApproval(String approvalId, String approverId, Instant approvedAt,
                                               Instant validUntil, String mandateId, int mandateVersion,
                                               String counterpartyId, long amountMinor, String currency) {
        return new HumanApproval(approvalId, approverId, approvedAt,
                validUntil == null ? approvedAt.plusSeconds(86_400) : validUntil,
                mandateId, mandateVersion, counterpartyId, amountMinor, currency,
                FIXTURE_APPROVAL_SIGNATURE);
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
