package com.agentnotary.core.acta;

import com.agentnotary.core.ledger.LedgerEffect;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.HumanApproval;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.model.RailConfirmation;
import com.agentnotary.core.sign.NotarySigner;
import com.agentnotary.core.verifier.InvariantVerifier;
import com.agentnotary.core.verifier.Verdict;
import java.time.Instant;
import java.util.Base64;
import java.util.List;

/**
 * Assembles one {@link ActaRecord}: runs the six invariants, seals and signs the hash, links it to the
 * chain head. Pure with respect to its inputs (all state - the chain head, the signer's key - is
 * supplied by the caller, not held here), so it is directly unit-testable without Spring.
 *
 * <p><b>ORDER CHANGED 2026-09-17 (independent verification, findings A and RM-2).</b> The verdicts are
 * now computed BEFORE the canonical facts, because {@code evidenceGrade} is now DERIVED from the
 * {@code RAIL_MATCH} verdict and {@code evidenceGrade} is now INSIDE the signed facts. There is no
 * circularity: the six invariants are pure functions of the raw inputs and never needed the hash.
 */
public final class ActaBuilder {

    private ActaBuilder() {
    }

    /** Convenience overload for callers with no replay knowledge (unit tests, pure fixtures): treats the
     *  approval and the rail transaction as first uses. The ingest path ({@code ActaStore}) must use the
     *  full form so {@code APPROVAL_REPLAYED} / {@code RAIL_TRANSACTION_REPLAYED} can actually fire. */
    public static ActaRecord build(String actaId, Instant notaryTimestamp, Instant railTimestampOrNull,
                                   MandateSnapshot mandateOrNull, ActionEventCore event,
                                   RailConfirmation railOrNull, HumanApproval approvalOrNull,
                                   long cumulativeDayTotalMinorIncludingThis, LedgerEffect ledgerEffect,
                                   long maxTimestampSkewSeconds, String previousHash, long chainSeq,
                                   NotarySigner signer) {
        return build(actaId, notaryTimestamp, railTimestampOrNull, mandateOrNull, event, railOrNull, approvalOrNull,
                cumulativeDayTotalMinorIncludingThis, ledgerEffect, maxTimestampSkewSeconds, previousHash, chainSeq,
                signer, true, true);
    }

    public static ActaRecord build(String actaId, Instant notaryTimestamp, Instant railTimestampOrNull,
                                   MandateSnapshot mandateOrNull, ActionEventCore event,
                                   RailConfirmation railOrNull, HumanApproval approvalOrNull,
                                   long cumulativeDayTotalMinorIncludingThis, LedgerEffect ledgerEffect,
                                   long maxTimestampSkewSeconds, String previousHash, long chainSeq,
                                   NotarySigner signer, boolean approvalFirstUse, boolean railTransactionFirstUse) {
        return build(actaId, notaryTimestamp, railTimestampOrNull, mandateOrNull, event, railOrNull, approvalOrNull,
                cumulativeDayTotalMinorIncludingThis, ledgerEffect, maxTimestampSkewSeconds, previousHash, chainSeq,
                signer, approvalFirstUse, railTransactionFirstUse, ActaCanonical.newActaSalt(),
                ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, null);
    }

    /**
     * The full v3 form.
     *
     * @param actaSalt 256 random bits, normally {@link ActaCanonical#newActaSalt()}. Taken as a PARAMETER
     *        rather than generated here so the ingest path owns it (and so a test can pin it and get a
     *        reproducible hash); the convenience overloads generate a fresh one.
     * @param evidenceSource {@link ActaCanonical#EVIDENCE_SOURCE_CLIENT_SUPPLIED} or
     *        {@link ActaCanonical#EVIDENCE_SOURCE_NOTARY_FETCHED}. The beta-2 ingest path can only
     *        produce the former; the parameter exists so the field is not structurally pinned to one
     *        value and so a rail adapter can set it without another format bump.
     * @param clientActionRefOrNull the client's own idempotency key for this action, or {@code null}.
     */
    public static ActaRecord build(String actaId, Instant notaryTimestamp, Instant railTimestampOrNull,
                                   MandateSnapshot mandateOrNull, ActionEventCore event,
                                   RailConfirmation railOrNull, HumanApproval approvalOrNull,
                                   long cumulativeDayTotalMinorIncludingThis, LedgerEffect ledgerEffect,
                                   long maxTimestampSkewSeconds, String previousHash, long chainSeq,
                                   NotarySigner signer, boolean approvalFirstUse, boolean railTransactionFirstUse,
                                   String actaSalt, String evidenceSource, String clientActionRefOrNull) {
        return build(actaId, notaryTimestamp, railTimestampOrNull, mandateOrNull, event, railOrNull, approvalOrNull,
                cumulativeDayTotalMinorIncludingThis, ledgerEffect, maxTimestampSkewSeconds, previousHash, chainSeq,
                signer, approvalFirstUse, railTransactionFirstUse, actaSalt, evidenceSource, clientActionRefOrNull,
                null);
    }

    /**
     * The full form since the four controls (Run 1, dec-189, 2026-09-25).
     *
     * @param counterpartyNewUnderMandateOrNull the notary's own observation for N7 "destinatario nuevo":
     *        {@code true} when no earlier acta under the same mandate id and principal naming this
     *        counterparty passed both MANDATE_RESPECTED and APPROVAL_VALID. Read ONLY when the mandate
     *        declares {@code newCounterpartyRequiresApproval}; ignored (and not recorded) otherwise. When
     *        the mandate declares it and the caller passes {@code null} (a caller with no chain knowledge,
     *        e.g. the convenience overloads), it is treated as {@code true} - the fail-closed reading:
     *        without a history, every counterparty is new. The ingest path always passes the real value.
     */
    public static ActaRecord build(String actaId, Instant notaryTimestamp, Instant railTimestampOrNull,
                                   MandateSnapshot mandateOrNull, ActionEventCore event,
                                   RailConfirmation railOrNull, HumanApproval approvalOrNull,
                                   long cumulativeDayTotalMinorIncludingThis, LedgerEffect ledgerEffect,
                                   long maxTimestampSkewSeconds, String previousHash, long chainSeq,
                                   NotarySigner signer, boolean approvalFirstUse, boolean railTransactionFirstUse,
                                   String actaSalt, String evidenceSource, String clientActionRefOrNull,
                                   Boolean counterpartyNewUnderMandateOrNull) {
        return build(actaId, notaryTimestamp, railTimestampOrNull, mandateOrNull, event, railOrNull, approvalOrNull,
                cumulativeDayTotalMinorIncludingThis, ledgerEffect, maxTimestampSkewSeconds, previousHash, chainSeq,
                signer, approvalFirstUse, railTransactionFirstUse, actaSalt, evidenceSource, clientActionRefOrNull,
                counterpartyNewUnderMandateOrNull, null, null);
    }

    /**
     * The full form since four-controls Run 2 (N5 "tope movil de velocidad", dec-189, 2026-09-25).
     *
     * @param rollingWindowTotalMinorIncludingThisOrNull the notary's own sum of the positive amounts it
     *        witnessed for this principal, mandate id and currency in {@code (now - window, now]},
     *        INCLUDING this action. Read and recorded ONLY when the snapshot declares a rolling window.
     *        When declared and {@code null} (a caller with no chain knowledge), this action alone is
     *        used: {@code max(amount, 0)} - the same convention as the unknown-mandate day total. The
     *        ingest path always passes the real value.
     * @param rollingWindowCountIncludingThisOrNull the matching count; when declared and {@code null},
     *        {@code 1} for a positive amount and {@code 0} otherwise.
     */
    public static ActaRecord build(String actaId, Instant notaryTimestamp, Instant railTimestampOrNull,
                                   MandateSnapshot mandateOrNull, ActionEventCore event,
                                   RailConfirmation railOrNull, HumanApproval approvalOrNull,
                                   long cumulativeDayTotalMinorIncludingThis, LedgerEffect ledgerEffect,
                                   long maxTimestampSkewSeconds, String previousHash, long chainSeq,
                                   NotarySigner signer, boolean approvalFirstUse, boolean railTransactionFirstUse,
                                   String actaSalt, String evidenceSource, String clientActionRefOrNull,
                                   Boolean counterpartyNewUnderMandateOrNull,
                                   Long rollingWindowTotalMinorIncludingThisOrNull,
                                   Integer rollingWindowCountIncludingThisOrNull) {
        return build(actaId, notaryTimestamp, railTimestampOrNull, mandateOrNull, event, railOrNull, approvalOrNull,
                cumulativeDayTotalMinorIncludingThis, ledgerEffect, maxTimestampSkewSeconds, previousHash, chainSeq,
                signer, approvalFirstUse, railTransactionFirstUse, actaSalt, evidenceSource, clientActionRefOrNull,
                counterpartyNewUnderMandateOrNull, rollingWindowTotalMinorIncludingThisOrNull,
                rollingWindowCountIncludingThisOrNull, null);
    }

    /**
     * The full form since four-controls Run 3 (N1 "tope por periodo", calendar month, dec-189, 2026-09-25).
     *
     * @param monthTotalMinorIncludingThisOrNull the notary's own saturating sum of the positive amounts it
     *        witnessed for this principal, mandate id and currency whose receive time falls in the same
     *        calendar month (in the snapshot's {@code capTimeZone}) as this action, INCLUDING this action.
     *        Read and recorded ONLY when the snapshot declares a month cap. When declared and {@code null}
     *        (a caller with no chain knowledge), this action alone is used: {@code max(amount, 0)}. The ingest
     *        path always passes the real value. The month key recorded next to it is derived here from the
     *        notary timestamp and the declared zone ({@link InvariantVerifier#monthPeriodKey}).
     */
    public static ActaRecord build(String actaId, Instant notaryTimestamp, Instant railTimestampOrNull,
                                   MandateSnapshot mandateOrNull, ActionEventCore event,
                                   RailConfirmation railOrNull, HumanApproval approvalOrNull,
                                   long cumulativeDayTotalMinorIncludingThis, LedgerEffect ledgerEffect,
                                   long maxTimestampSkewSeconds, String previousHash, long chainSeq,
                                   NotarySigner signer, boolean approvalFirstUse, boolean railTransactionFirstUse,
                                   String actaSalt, String evidenceSource, String clientActionRefOrNull,
                                   Boolean counterpartyNewUnderMandateOrNull,
                                   Long rollingWindowTotalMinorIncludingThisOrNull,
                                   Integer rollingWindowCountIncludingThisOrNull,
                                   Long monthTotalMinorIncludingThisOrNull) {
        return build(actaId, notaryTimestamp, railTimestampOrNull, mandateOrNull, event, railOrNull, approvalOrNull,
                cumulativeDayTotalMinorIncludingThis, ledgerEffect, maxTimestampSkewSeconds, previousHash, chainSeq,
                signer, approvalFirstUse, railTransactionFirstUse, actaSalt, evidenceSource, clientActionRefOrNull,
                counterpartyNewUnderMandateOrNull, rollingWindowTotalMinorIncludingThisOrNull,
                rollingWindowCountIncludingThisOrNull, monthTotalMinorIncludingThisOrNull, null);
    }

    /**
     * The full form since four-controls Run 4 (N6 "tope acumulado por destinatario", dec-189, 2026-09-25).
     *
     * @param counterpartyPeriodTotalMinorIncludingThisOrNull the notary's own saturating sum of the positive
     *        amounts it witnessed for this principal, mandate id, currency and normalised counterparty over the
     *        snapshot's declared period (calendar month in {@code capTimeZone}, or the rolling window), INCLUDING
     *        this action. Read and recorded ONLY when the snapshot declares the per-counterparty cap. When declared
     *        and {@code null} (a caller with no chain knowledge), this action alone is used:
     *        {@code max(amount, 0)}. The ingest path always passes the real value. For CALENDAR_MONTH the month
     *        key recorded next to it is derived here from the notary timestamp and the declared zone.
     */
    public static ActaRecord build(String actaId, Instant notaryTimestamp, Instant railTimestampOrNull,
                                   MandateSnapshot mandateOrNull, ActionEventCore event,
                                   RailConfirmation railOrNull, HumanApproval approvalOrNull,
                                   long cumulativeDayTotalMinorIncludingThis, LedgerEffect ledgerEffect,
                                   long maxTimestampSkewSeconds, String previousHash, long chainSeq,
                                   NotarySigner signer, boolean approvalFirstUse, boolean railTransactionFirstUse,
                                   String actaSalt, String evidenceSource, String clientActionRefOrNull,
                                   Boolean counterpartyNewUnderMandateOrNull,
                                   Long rollingWindowTotalMinorIncludingThisOrNull,
                                   Integer rollingWindowCountIncludingThisOrNull,
                                   Long monthTotalMinorIncludingThisOrNull,
                                   Long counterpartyPeriodTotalMinorIncludingThisOrNull) {
        return build(actaId, notaryTimestamp, railTimestampOrNull, mandateOrNull, event, railOrNull, approvalOrNull,
                cumulativeDayTotalMinorIncludingThis, ledgerEffect, maxTimestampSkewSeconds, previousHash, chainSeq,
                signer, approvalFirstUse, railTransactionFirstUse, actaSalt, evidenceSource, clientActionRefOrNull,
                counterpartyNewUnderMandateOrNull, rollingWindowTotalMinorIncludingThisOrNull,
                rollingWindowCountIncludingThisOrNull, monthTotalMinorIncludingThisOrNull,
                counterpartyPeriodTotalMinorIncludingThisOrNull, null);
    }

    /** P3-F refusal receipts (2026-10-05): the full form. {@code refusalOrNull} is accepted only for a
     *  well-formed refusal event (actionType "refusal", amountMinor 0, attemptedAmountMinor >= 1, non-empty code,
     *  attemptedAsset and ledgerEventRef - see RefusalFacts.isRefusal); a refusal
     *  acta is always {@code agent-notary-acta/v5}, so its facts are signed even under a control-free mandate. */
    public static ActaRecord build(String actaId, Instant notaryTimestamp, Instant railTimestampOrNull,
                                   MandateSnapshot mandateOrNull, ActionEventCore event,
                                   RailConfirmation railOrNull, HumanApproval approvalOrNull,
                                   long cumulativeDayTotalMinorIncludingThis, LedgerEffect ledgerEffect,
                                   long maxTimestampSkewSeconds, String previousHash, long chainSeq,
                                   NotarySigner signer, boolean approvalFirstUse, boolean railTransactionFirstUse,
                                   String actaSalt, String evidenceSource, String clientActionRefOrNull,
                                   Boolean counterpartyNewUnderMandateOrNull,
                                   Long rollingWindowTotalMinorIncludingThisOrNull,
                                   Integer rollingWindowCountIncludingThisOrNull,
                                   Long monthTotalMinorIncludingThisOrNull,
                                   Long counterpartyPeriodTotalMinorIncludingThisOrNull,
                                   com.agentnotary.core.model.RefusalFacts refusalOrNull) {
        boolean isRefusal = com.agentnotary.core.model.RefusalFacts.isRefusal(event, refusalOrNull);
        if (refusalOrNull != null && !isRefusal) {
            throw new IllegalArgumentException("refusal facts are accepted only for actionType \"refusal\" with "
                    + "amountMinor 0, attemptedAmountMinor >= 1 and a non-empty code, attemptedAsset and ledgerEventRef");
        }

        // v5 iff the mandate declares a control OR the acta is a refusal (P3-F, plan v6 N23); v4 (byte-identical
        // to before) otherwise.
        boolean declaresControl = mandateOrNull != null && mandateOrNull.declaresAnyControl();
        String actaFormatVersion = (declaresControl || isRefusal) ? ActaCanonical.ACTA_FORMAT_VERSION_V5
                : ActaCanonical.ACTA_FORMAT_VERSION;
        // Run 2: each observation is recorded only for ITS control (Run 1 keyed N7 on "any control", which
        // was the same thing while N7 was the only control).
        boolean declaresNewCounterparty = mandateOrNull != null
                && Boolean.TRUE.equals(mandateOrNull.newCounterpartyRequiresApproval());
        Boolean counterpartyNewUnderMandate = !declaresNewCounterparty ? null
                : (counterpartyNewUnderMandateOrNull == null ? Boolean.TRUE : counterpartyNewUnderMandateOrNull);
        boolean declaresRollingWindow = mandateOrNull != null && mandateOrNull.declaresRollingWindow();
        Long rollingWindowTotal = !declaresRollingWindow ? null
                : (rollingWindowTotalMinorIncludingThisOrNull != null ? rollingWindowTotalMinorIncludingThisOrNull
                        : Long.valueOf(Math.max(event.amountMinor(), 0L)));
        Integer rollingWindowCount = !declaresRollingWindow ? null
                : (rollingWindowCountIncludingThisOrNull != null ? rollingWindowCountIncludingThisOrNull
                        : Integer.valueOf(event.amountMinor() > 0 ? 1 : 0));
        // Run 3 (N1): recorded only when the month cap is declared, so N7/N5 v5 bytes are unchanged.
        boolean declaresMonthCap = mandateOrNull != null && mandateOrNull.declaresMonthCap();
        Long monthTotal = !declaresMonthCap ? null
                : (monthTotalMinorIncludingThisOrNull != null ? monthTotalMinorIncludingThisOrNull
                        : Long.valueOf(Math.max(event.amountMinor(), 0L)));
        String monthPeriodKey = !declaresMonthCap ? null
                : InvariantVerifier.monthPeriodKey(ActaCanonical.toNotarySecond(notaryTimestamp),
                        mandateOrNull.capTimeZone());
        // Run 4 (N6): recorded only when the per-counterparty cap is declared, so N7/N5/N1 v5 bytes are unchanged.
        boolean declaresCounterpartyCap = mandateOrNull != null && mandateOrNull.declaresCounterpartyCap();
        Long counterpartyPeriodTotal = !declaresCounterpartyCap ? null
                : (counterpartyPeriodTotalMinorIncludingThisOrNull != null ? counterpartyPeriodTotalMinorIncludingThisOrNull
                        : Long.valueOf(Math.max(event.amountMinor(), 0L)));
        String counterpartyPeriodKey = !(declaresCounterpartyCap && mandateOrNull.declaresCounterpartyCalendarPeriod())
                ? null
                : InvariantVerifier.monthPeriodKey(ActaCanonical.toNotarySecond(notaryTimestamp),
                        mandateOrNull.capTimeZone());

        // Invariant 3/4 need a non-null MandateSnapshot to evaluate their sub-rules; when the mandate is
        // unknown, mandateRespected() itself reports MANDATE_VERSION_UNKNOWN - but the hash still needs a
        // stable snapshot to hash over. We use an explicit "absent" sentinel snapshot in that case so the
        // canonical facts string stays well-defined even for a rejected reference.
        MandateSnapshot mandateForFacts = mandateOrNull != null ? mandateOrNull : ActaBuilder.absentMandateSnapshot(event);

        // PRIVACY-DESIGN change A4: the acta carries WHOLE-SECOND notary timestamps. Applied HERE, to the
        // values that are both stored AND hashed, so stored == hashed and a stray nanosecond can never be
        // edited on a stored file without breaking the core hash. See ActaCanonical.toNotarySecond for
        // why it rounds up rather than down.
        Instant notarySecond = ActaCanonical.toNotarySecond(notaryTimestamp);
        Instant railSecond = ActaCanonical.toNotarySecond(railTimestampOrNull);

        // notarySecond doubles as receivedAt (see ActaRecord javadoc, MR-1/MR-2/MR-3 fixes): the notary's
        // OWN clock reading, never client-controlled, is what the TIMESTAMP_SKEW check compares
        // event.occurredAt() against AND what the mandate validity window is evaluated at.
        Verdict railMatch = InvariantVerifier.railMatch(event, railOrNull, railTransactionFirstUse, railSecond);

        List<Verdict> verdicts = List.of(
                InvariantVerifier.moneyConservation(ledgerEffect.debitTotalMinor(), ledgerEffect.creditTotalMinor(),
                        event.amountMinor()),
                InvariantVerifier.noOverdraft(ledgerEffect.debitPostBalanceMinor(), ledgerEffect.creditPostBalanceMinor()),
                InvariantVerifier.mandateRespected(mandateOrNull, event, cumulativeDayTotalMinorIncludingThis,
                        notarySecond, maxTimestampSkewSeconds, ledgerEffect, rollingWindowTotal, rollingWindowCount,
                        monthTotal, counterpartyPeriodTotal, refusalOrNull),
                InvariantVerifier.approvalPresentWhenRequired(mandateOrNull, event, approvalOrNull, approvalFirstUse,
                        notarySecond, Boolean.TRUE.equals(counterpartyNewUnderMandate)),
                railMatch,
                // CC-6 / finding C: the stored verdict is an explicit "not checked here" marker, never a
                // self-comparison dressed as a passed check. Since 2026-09-17 20:25 (open item O8) it also
                // carries a DISTINCT RULE NAME, so a machine cannot read CHAIN_CONTINUITY=true off it.
                InvariantVerifier.chainUnverifiedAtCreation(previousHash));

        // RM-2 / "evidence grade" finding: ATTESTED is gated on the RAIL_MATCH VERDICT, not on the mere
        // PRESENCE of a rail confirmation. Beta-1 stamped ATTESTED on a confirmation with a blank
        // transaction id, and on one that outright CONTRADICTED the intent while RAIL_MATCH failed.
        // NOTE: SIGNED is not a value this method can produce at all - see the grade ladder in
        // EVIDENCE-GRADE-POLICY-v0 and ActaTamperAdversarialTest#noInputPathEmitsSigned.
        String evidenceGrade = (railOrNull != null && railMatch.pass()) ? "ATTESTED" : "DECLARED";

        ActaCanonical.SignedAttributes attributes = new ActaCanonical.SignedAttributes(
                actaFormatVersion, evidenceGrade, chainSeq, signer.algorithm(),
                approvalFirstUse, railTransactionFirstUse, actaSalt, evidenceSource, null, clientActionRefOrNull);

        String facts = ActaCanonical.canonicalFacts(actaId, notarySecond, railSecond, mandateForFacts,
                event, railOrNull, approvalOrNull, cumulativeDayTotalMinorIncludingThis, ledgerEffect,
                maxTimestampSkewSeconds, attributes, counterpartyNewUnderMandate, rollingWindowTotal,
                rollingWindowCount, monthTotal, monthPeriodKey, counterpartyPeriodTotal, counterpartyPeriodKey,
                refusalOrNull);
        String coreHash = ActaCanonical.coreHash(facts);

        // PRIVACY-DESIGN change A2: the sealed hash commits to the DIGEST of the verdicts, not their text.
        String verdictsDigest = ActaCanonical.canonicalVerdictsDigest(verdicts);
        String sealedHash = ActaCanonical.sealedHash(previousHash, coreHash, verdictsDigest);
        byte[] signature = signer.sign(ActaCanonical.signatureMessage(actaFormatVersion, sealedHash));

        return new ActaRecord(actaId, notarySecond, railSecond, mandateForFacts, event, railOrNull,
                approvalOrNull, cumulativeDayTotalMinorIncludingThis, ledgerEffect, maxTimestampSkewSeconds,
                verdicts, previousHash, coreHash, sealedHash, signer.algorithm(),
                Base64.getEncoder().encodeToString(signature), signer.publicKeyBase64(), evidenceGrade, chainSeq,
                actaFormatVersion, approvalFirstUse, railTransactionFirstUse,
                actaSalt, evidenceSource, null, clientActionRefOrNull, counterpartyNewUnderMandate,
                rollingWindowTotal, rollingWindowCount, monthTotal, monthPeriodKey, counterpartyPeriodTotal,
                counterpartyPeriodKey, refusalOrNull);
    }

    private static MandateSnapshot absentMandateSnapshot(ActionEventCore event) {
        return new MandateSnapshot("UNKNOWN", 0, "UNKNOWN", 0L, 0L, java.util.Set.of(), java.util.Set.of(),
                java.util.Set.of(), null, java.util.Set.of(), event.occurredAt(), event.occurredAt());
    }
}
