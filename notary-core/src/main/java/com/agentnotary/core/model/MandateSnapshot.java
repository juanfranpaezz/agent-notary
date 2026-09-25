package com.agentnotary.core.model;

import java.time.Instant;
import java.util.Set;

/**
 * The subset of a {@link Mandate} that is embedded verbatim into every acta it governs, so that an
 * offline verifier (no access to the live mandate registry) can re-derive the six invariants purely
 * from the acta's own data (ACTA-SPEC-v0.md section 5).
 *
 * <p><b>{@code principalId} ADDED 2026-09-22 (adversarial false-PASS measurement, finding B09 - the
 * strongest finding of that run).</b> Until this field existed the snapshot said WHAT an agent could
 * spend but never WHOSE money it could spend, so nothing in a sealed acta - online or offline - bound
 * the mandate to the account the {@code ledgerEffect} actually debited. A record citing mandate
 * {@code file-p} while debiting {@code principal:someone-else:USD} verified {@code OVERALL=PASS} with
 * every hash and the signature intact. Every other limit in the system (per-transaction, per-day,
 * currency, allow/deny lists) is enforced against a mandate, so an unbound mandate made the whole
 * enforcement surface sidesteppable by naming a different principal. The binding is now checked by
 * {@link com.agentnotary.core.verifier.InvariantVerifier#mandateRespected} and fails as
 * {@code PRINCIPAL_NOT_BOUND_TO_MANDATE}.
 *
 * <p><b>{@code approverAllowList} ADDED 2026-09-22 (finding A18).</b> ACTA-SPEC section 2 says a
 * mandate carries "approval rules: which actions need a human approval AND WHO CAN GIVE IT". The
 * second half had no field, so any string in {@code approverId} was accepted - the measurement used
 * the literal {@code random-guy} and got {@code APPROVAL_VALID=PASS}. Entries are NORMALISED approver
 * identifiers (see {@code InvariantVerifier.normalizeId}). It is FAIL-CLOSED: an EMPTY list authorises
 * NOBODY, so a mandate that sets an {@code approvalRequiredThresholdMinor} without naming an approver
 * can no longer have that threshold satisfied. That is deliberate and it is NOT the
 * {@code counterpartyAllowList} convention (where empty means unrestricted): "a human must approve,
 * and I will not say which human" is not an approval rule, it is the absence of one.
 */
public record MandateSnapshot(
        String mandateId,
        int version,
        String principalId,
        long perTransactionMaxMinor,
        long perDayMaxMinor,
        Set<String> allowedCurrencies,
        Set<String> counterpartyAllowList,
        Set<String> counterpartyDenyList,
        Long approvalRequiredThresholdMinor,
        Set<String> approverAllowList,
        Instant validFrom,
        Instant validUntil,
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
        Boolean newCounterpartyRequiresApproval) {

    /** N7 "destinatario nuevo" (four-controls Run 1, dec-189, 2026-09-25): {@code true} means a first
     *  payment to a counterparty never seen under this mandate needs a human approval. {@code false} and
     *  {@code null} both mean OFF and are stored as {@code null}, so a mandate that does not use the
     *  control emits the unchanged {@code agent-notary-acta/v4} bytes (the key is omitted, never
     *  written as {@code null} or {@code false}). */
    public MandateSnapshot {
        approverAllowList = approverAllowList == null ? Set.of() : Set.copyOf(approverAllowList);
        newCounterpartyRequiresApproval = Boolean.TRUE.equals(newCounterpartyRequiresApproval) ? Boolean.TRUE : null;
    }

    /** Arity before the four controls (2026-09-25): declares no control. */
    public MandateSnapshot(String mandateId, int version, String principalId, long perTransactionMaxMinor,
                           long perDayMaxMinor, Set<String> allowedCurrencies, Set<String> counterpartyAllowList,
                           Set<String> counterpartyDenyList, Long approvalRequiredThresholdMinor,
                           Set<String> approverAllowList, Instant validFrom, Instant validUntil) {
        this(mandateId, version, principalId, perTransactionMaxMinor, perDayMaxMinor, allowedCurrencies,
                counterpartyAllowList, counterpartyDenyList, approvalRequiredThresholdMinor, approverAllowList,
                validFrom, validUntil, null);
    }

    /** {@code true} iff this snapshot declares at least one of the four-controls fields, which is what
     *  moves an acta from {@code agent-notary-acta/v4} to {@code agent-notary-acta/v5}. Run 1 has one
     *  such field. Not a JSON property (not a bean-style name). */
    public boolean declaresAnyControl() {
        return newCounterpartyRequiresApproval != null;
    }
}
