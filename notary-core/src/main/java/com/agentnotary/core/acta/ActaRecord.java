package com.agentnotary.core.acta;

import com.agentnotary.core.ledger.LedgerEffect;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.HumanApproval;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.model.RailConfirmation;
import com.agentnotary.core.verifier.Verdict;
import java.time.Instant;
import java.util.List;

/**
 * The acta: the record plus verdicts plus signature (ACTA-SPEC-v0.md section 5) - a portable signed
 * receipt any third party can verify offline with the notary's public key.
 *
 * <p>{@code notaryTimestamp} doubles as {@code receivedAt} for MR-1/MR-2 (adversarial review
 * 2026-09-15): it is the notary's OWN clock reading at ingest time, never client-controlled, and is
 * what {@code ActaStore} keys the per-day cadence bucket by and what
 * {@link com.agentnotary.core.verifier.InvariantVerifier#mandateRespected} compares
 * {@code event.occurredAt()} against for the {@code TIMESTAMP_SKEW} check (allowed skew:
 * {@link #maxTimestampSkewSeconds()}, embedded here so an offline verifier can re-run that exact check).
 * Since 2026-09-17 the notary's own {@code receivedAt} is ALSO what the mandate validity window is
 * checked against (defect MR-3 / finding B), not the client-supplied {@code occurredAt}.
 *
 * <p>THREE FIELDS ADDED 2026-09-17 (independent verification 2026-09-17):
 * <ul>
 *   <li>{@code actaFormatVersion} - the wire/hash format this record was sealed in. Present so an acta
 *       from the older, weaker format is REFUSED with a reason instead of silently re-hashed
 *       (see {@link ActaCanonical#formatRejectionReasonOrNull}).</li>
 *   <li>{@code approvalFirstUse} - the notary's own observation that this approval id had not been seen
 *       before (defect AV-2: one approval object authorised five payments).</li>
 *   <li>{@code railTransactionFirstUse} - the notary's own observation that this rail transaction id had
 *       not been seen before (defects CC-1 and RM-3: the same rail transaction settled two actions).</li>
 * </ul>
 * All three are inside the signed canonical facts, so none of them can be edited on a stored file.
 *
 * <p>FOUR MORE FIELDS ADDED 2026-09-17 20:25 with the {@code agent-notary-acta/v3} bump, all likewise
 * inside the signed canonical facts:
 * <ul>
 *   <li>{@code actaSalt} - 256 random bits generated at ingest, the FIRST element of the canonical facts
 *       (PRIVACY-DESIGN-v0 change A1). Without it {@code coreHash} is a commitment over a guessable field
 *       space: someone holding only a published hash can confirm a suspected
 *       (principal, counterparty, amount) triple by recomputing it.</li>
 *   <li>{@code evidenceSource} - {@code CLIENT_SUPPLIED} or {@code NOTARY_FETCHED}
 *       (EVIDENCE-GRADE-POLICY-v0 ACTION A4). Every acta this build emits is {@code CLIENT_SUPPLIED}: the
 *       rail confirmation arrives in the SAME payload as the intent it is supposed to corroborate, so an
 *       {@code ATTESTED} grade means "the client's two statements agree", never "the rail told us".</li>
 *   <li>{@code bodyErasedAt} - nullable, {@code null} on every acta this build emits
 *       (PRIVACY-DESIGN-v0 change A6). Reserved now so the erasure mechanism, which waits for
 *       persistence, does not force a fourth format bump onto receipts a partner already holds.</li>
 *   <li>{@code clientActionRefOrNull} - the client's own idempotency key. It decides whether a retried
 *       submission is the SAME action, so it has to be signed (SDK/MCP interface finding).</li>
 * </ul>
 */
public record ActaRecord(
        String actaId,
        Instant notaryTimestamp,
        Instant railTimestampOrNull,
        MandateSnapshot mandateSnapshot,
        ActionEventCore event,
        RailConfirmation railConfirmationOrNull,
        HumanApproval approvalOrNull,
        long cumulativeDayTotalMinorIncludingThis,
        LedgerEffect ledgerEffect,
        long maxTimestampSkewSeconds,
        List<Verdict> verdicts,
        String previousHash,
        String coreHash,
        String hash,
        String signatureAlgorithm,
        String signatureBase64,
        String notaryPublicKeyBase64,
        String evidenceGrade,
        long chainSeq,
        String actaFormatVersion,
        boolean approvalFirstUse,
        boolean railTransactionFirstUse,
        String actaSalt,
        String evidenceSource,
        Instant bodyErasedAt,
        String clientActionRefOrNull,
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
        Boolean counterpartyNewUnderMandate,
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
        Long rollingWindowTotalMinorIncludingThis,
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
        Integer rollingWindowCountIncludingThis,
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
        Long monthTotalMinorIncludingThis,
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
        String monthPeriodKey,
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
        Long counterpartyPeriodTotalMinorIncludingThis,
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
        String counterpartyPeriodKey,
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
        com.agentnotary.core.model.RefusalFacts refusal) {

    /** Arity before P3-F refusal receipts (2026-10-05): every acta that is not a refusal carries no refusal
     *  facts; {@code refusal} is {@code null} and omitted from the JSON, so its bytes are unchanged. */
    public ActaRecord(String actaId, Instant notaryTimestamp, Instant railTimestampOrNull,
                      MandateSnapshot mandateSnapshot, ActionEventCore event, RailConfirmation railConfirmationOrNull,
                      HumanApproval approvalOrNull, long cumulativeDayTotalMinorIncludingThis, LedgerEffect ledgerEffect,
                      long maxTimestampSkewSeconds, List<Verdict> verdicts, String previousHash, String coreHash,
                      String hash, String signatureAlgorithm, String signatureBase64, String notaryPublicKeyBase64,
                      String evidenceGrade, long chainSeq, String actaFormatVersion, boolean approvalFirstUse,
                      boolean railTransactionFirstUse, String actaSalt, String evidenceSource, Instant bodyErasedAt,
                      String clientActionRefOrNull, Boolean counterpartyNewUnderMandate,
                      Long rollingWindowTotalMinorIncludingThis, Integer rollingWindowCountIncludingThis,
                      Long monthTotalMinorIncludingThis, String monthPeriodKey,
                      Long counterpartyPeriodTotalMinorIncludingThis, String counterpartyPeriodKey) {
        this(actaId, notaryTimestamp, railTimestampOrNull, mandateSnapshot, event, railConfirmationOrNull,
                approvalOrNull, cumulativeDayTotalMinorIncludingThis, ledgerEffect, maxTimestampSkewSeconds, verdicts,
                previousHash, coreHash, hash, signatureAlgorithm, signatureBase64, notaryPublicKeyBase64,
                evidenceGrade, chainSeq, actaFormatVersion, approvalFirstUse, railTransactionFirstUse, actaSalt,
                evidenceSource, bodyErasedAt, clientActionRefOrNull, counterpartyNewUnderMandate,
                rollingWindowTotalMinorIncludingThis, rollingWindowCountIncludingThis, monthTotalMinorIncludingThis,
                monthPeriodKey, counterpartyPeriodTotalMinorIncludingThis, counterpartyPeriodKey, null);
    }

    /** Arity before the four controls (2026-09-25): an {@code agent-notary-acta/v4} record, which
     *  carries no control observation. {@code counterpartyNewUnderMandate} (N7, v5 only) is the
     *  notary's own observation, taken before this acta, that no earlier acta under the same mandate id
     *  and principal naming this counterparty passed both MANDATE_RESPECTED and APPROVAL_VALID. It is
     *  inside the signed v5 facts tail; {@code null} on every v4 acta and omitted from its JSON. */
    public ActaRecord(String actaId, Instant notaryTimestamp, Instant railTimestampOrNull,
                      MandateSnapshot mandateSnapshot, ActionEventCore event, RailConfirmation railConfirmationOrNull,
                      HumanApproval approvalOrNull, long cumulativeDayTotalMinorIncludingThis, LedgerEffect ledgerEffect,
                      long maxTimestampSkewSeconds, List<Verdict> verdicts, String previousHash, String coreHash,
                      String hash, String signatureAlgorithm, String signatureBase64, String notaryPublicKeyBase64,
                      String evidenceGrade, long chainSeq, String actaFormatVersion, boolean approvalFirstUse,
                      boolean railTransactionFirstUse, String actaSalt, String evidenceSource, Instant bodyErasedAt,
                      String clientActionRefOrNull) {
        this(actaId, notaryTimestamp, railTimestampOrNull, mandateSnapshot, event, railConfirmationOrNull,
                approvalOrNull, cumulativeDayTotalMinorIncludingThis, ledgerEffect, maxTimestampSkewSeconds, verdicts,
                previousHash, coreHash, hash, signatureAlgorithm, signatureBase64, notaryPublicKeyBase64,
                evidenceGrade, chainSeq, actaFormatVersion, approvalFirstUse, railTransactionFirstUse, actaSalt,
                evidenceSource, bodyErasedAt, clientActionRefOrNull, null);
    }

    /** Arity of four-controls Run 1 (N7 observation only, 2026-09-25): carries no N5 observation.
     *  {@code rollingWindowTotalMinorIncludingThis} / {@code rollingWindowCountIncludingThis} (N5, Run 2,
     *  v5 only) are the notary's own sum and count of the positive-amount actions it witnessed for the
     *  same principal, mandate id and currency in the declared window, including this one. Inside the
     *  signed v5 facts tail when the snapshot declares a rolling window; {@code null} and omitted from the
     *  JSON otherwise. */
    public ActaRecord(String actaId, Instant notaryTimestamp, Instant railTimestampOrNull,
                      MandateSnapshot mandateSnapshot, ActionEventCore event, RailConfirmation railConfirmationOrNull,
                      HumanApproval approvalOrNull, long cumulativeDayTotalMinorIncludingThis, LedgerEffect ledgerEffect,
                      long maxTimestampSkewSeconds, List<Verdict> verdicts, String previousHash, String coreHash,
                      String hash, String signatureAlgorithm, String signatureBase64, String notaryPublicKeyBase64,
                      String evidenceGrade, long chainSeq, String actaFormatVersion, boolean approvalFirstUse,
                      boolean railTransactionFirstUse, String actaSalt, String evidenceSource, Instant bodyErasedAt,
                      String clientActionRefOrNull, Boolean counterpartyNewUnderMandate) {
        this(actaId, notaryTimestamp, railTimestampOrNull, mandateSnapshot, event, railConfirmationOrNull,
                approvalOrNull, cumulativeDayTotalMinorIncludingThis, ledgerEffect, maxTimestampSkewSeconds, verdicts,
                previousHash, coreHash, hash, signatureAlgorithm, signatureBase64, notaryPublicKeyBase64,
                evidenceGrade, chainSeq, actaFormatVersion, approvalFirstUse, railTransactionFirstUse, actaSalt,
                evidenceSource, bodyErasedAt, clientActionRefOrNull, counterpartyNewUnderMandate, null, null);
    }

    /** Arity of four-controls Run 3 (N7 + N5 + N1 observations, 2026-09-25): carries no N6 observation.
     *  {@code counterpartyPeriodTotalMinorIncludingThis} (N6, Run 4, v5 only) is the notary's own saturating
     *  sum of the positive-amount actions it witnessed for the same principal, mandate id, currency and
     *  normalised counterparty over the mandate's declared period, including this one;
     *  {@code counterpartyPeriodKey} is that calendar month as {@code yyyy-MM@zone} (CALENDAR_MONTH only,
     *  {@code null} for ROLLING). Inside the signed v5 facts tail when the snapshot declares the N6 cap;
     *  {@code null} and omitted from the JSON otherwise. */
    public ActaRecord(String actaId, Instant notaryTimestamp, Instant railTimestampOrNull,
                      MandateSnapshot mandateSnapshot, ActionEventCore event, RailConfirmation railConfirmationOrNull,
                      HumanApproval approvalOrNull, long cumulativeDayTotalMinorIncludingThis, LedgerEffect ledgerEffect,
                      long maxTimestampSkewSeconds, List<Verdict> verdicts, String previousHash, String coreHash,
                      String hash, String signatureAlgorithm, String signatureBase64, String notaryPublicKeyBase64,
                      String evidenceGrade, long chainSeq, String actaFormatVersion, boolean approvalFirstUse,
                      boolean railTransactionFirstUse, String actaSalt, String evidenceSource, Instant bodyErasedAt,
                      String clientActionRefOrNull, Boolean counterpartyNewUnderMandate,
                      Long rollingWindowTotalMinorIncludingThis, Integer rollingWindowCountIncludingThis,
                      Long monthTotalMinorIncludingThis, String monthPeriodKey) {
        this(actaId, notaryTimestamp, railTimestampOrNull, mandateSnapshot, event, railConfirmationOrNull,
                approvalOrNull, cumulativeDayTotalMinorIncludingThis, ledgerEffect, maxTimestampSkewSeconds, verdicts,
                previousHash, coreHash, hash, signatureAlgorithm, signatureBase64, notaryPublicKeyBase64,
                evidenceGrade, chainSeq, actaFormatVersion, approvalFirstUse, railTransactionFirstUse, actaSalt,
                evidenceSource, bodyErasedAt, clientActionRefOrNull, counterpartyNewUnderMandate,
                rollingWindowTotalMinorIncludingThis, rollingWindowCountIncludingThis, monthTotalMinorIncludingThis,
                monthPeriodKey, null, null);
    }

    /** Arity of four-controls Run 2 (N7 + N5 observations, 2026-09-25): carries no N1 observation.
     *  {@code monthTotalMinorIncludingThis} / {@code monthPeriodKey} (N1, Run 3, v5 only) are the notary's own
     *  saturating sum of the positive-amount actions it witnessed for the same principal, mandate id and
     *  currency in the same calendar month (mandate's {@code capTimeZone}) including this one, and that month
     *  as {@code yyyy-MM@zone}. Inside the signed v5 facts tail when the snapshot declares a month cap;
     *  {@code null} and omitted from the JSON otherwise. */
    public ActaRecord(String actaId, Instant notaryTimestamp, Instant railTimestampOrNull,
                      MandateSnapshot mandateSnapshot, ActionEventCore event, RailConfirmation railConfirmationOrNull,
                      HumanApproval approvalOrNull, long cumulativeDayTotalMinorIncludingThis, LedgerEffect ledgerEffect,
                      long maxTimestampSkewSeconds, List<Verdict> verdicts, String previousHash, String coreHash,
                      String hash, String signatureAlgorithm, String signatureBase64, String notaryPublicKeyBase64,
                      String evidenceGrade, long chainSeq, String actaFormatVersion, boolean approvalFirstUse,
                      boolean railTransactionFirstUse, String actaSalt, String evidenceSource, Instant bodyErasedAt,
                      String clientActionRefOrNull, Boolean counterpartyNewUnderMandate,
                      Long rollingWindowTotalMinorIncludingThis, Integer rollingWindowCountIncludingThis) {
        this(actaId, notaryTimestamp, railTimestampOrNull, mandateSnapshot, event, railConfirmationOrNull,
                approvalOrNull, cumulativeDayTotalMinorIncludingThis, ledgerEffect, maxTimestampSkewSeconds, verdicts,
                previousHash, coreHash, hash, signatureAlgorithm, signatureBase64, notaryPublicKeyBase64,
                evidenceGrade, chainSeq, actaFormatVersion, approvalFirstUse, railTransactionFirstUse, actaSalt,
                evidenceSource, bodyErasedAt, clientActionRefOrNull, counterpartyNewUnderMandate,
                rollingWindowTotalMinorIncludingThis, rollingWindowCountIncludingThis, null, null);
    }

    public boolean allPass() {
        return verdicts.stream().allMatch(Verdict::pass);
    }

    public List<String> failingRules() {
        return verdicts.stream().filter(v -> !v.pass()).map(Verdict::rule).toList();
    }

    /**
     * The canonical invariant rules this acta does NOT carry a performed verdict for (open item O8).
     *
     * <p>A freshly sealed acta cannot check its own chain link - there is no independent source at
     * sealing time - so it carries {@code CHAIN_CONTINUITY_UNVERIFIED} instead of
     * {@code CHAIN_CONTINUITY}, and this method returns {@code [CHAIN_CONTINUITY]} for it. Read THIS
     * rather than ANDing {@code verdicts[].pass}: the boolean AND is true for an honest acta whose chain
     * link nobody has checked, which is exactly how a machine consumer got fooled before v3.
     */
    public List<String> unperformedChecks() {
        List<String> present = verdicts.stream().map(Verdict::rule).toList();
        return com.agentnotary.core.verifier.InvariantVerifier.CANONICAL_RULES.stream()
                .filter(rule -> !present.contains(rule))
                .toList();
    }
}
