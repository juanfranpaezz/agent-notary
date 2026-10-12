package com.agentnotary.core.acta;

import com.agentnotary.core.ledger.LedgerAccountRef;
import com.agentnotary.core.ledger.LedgerEffect;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.HumanApproval;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.model.RailConfirmation;
import com.agentnotary.core.verifier.Verdict;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Comparator;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Deterministic, dependency-free hashing for an acta.
 *
 * <p>TWO-LAYER HASH, to avoid a circular dependency between "the hash covers the verdicts" and "the
 * verdicts need the hash" (chain-continuity is one of the six invariants):
 * <ol>
 *   <li>{@code coreHash} = SHA-256 of the record's FACTS ONLY (salt, mandate snapshot, event, rail
 *       confirmation, approval, ledger effect, cumulative day total, plus the signed attributes below).
 *       Computable before any verdict exists.</li>
 *   <li>The six verdicts are computed FROM those facts (see {@code ActaBuilder}).</li>
 *   <li>{@code hash} (the sealed, chained, SIGNED hash) = SHA-256 of
 *       {@code previousHash | coreHash | SHA-256(canonicalVerdicts)}. This is what gets chained and
 *       signed, and it DOES cover the verdicts.</li>
 * </ol>
 *
 * <h2>v3, 2026-09-17 20:25 - why the format moved again</h2>
 *
 * <p><b>THE CRITICAL DEFECT (open items O1/O2, attacks N9 and N10).</b> Until v2 the canonical facts were
 * built by joining unescaped field values with a {@code '|'} character, and sets were joined with
 * {@code ','} INSIDE one of those pipe-delimited fields. That encoding is NOT UNIQUELY DECODABLE, so two
 * semantically different actas could produce the identical byte string, the identical {@code coreHash},
 * the identical sealed hash and therefore the identical signature. The 2026-09-17 17:10 independent
 * verification MEASURED it end to end: an acta with
 * {@code railReference="0xREALRAILTX|sha256:AAAA"}, {@code agentIntentHash="sha256:BBBB"} and a rewritten
 * copy with {@code railReference="0xREALRAILTX"}, {@code agentIntentHash="sha256:AAAA|sha256:BBBB"}
 * produced coreHash {@code 497eaf8c...} for BOTH, and the shipped {@code acta-verify.jar} printed
 * {@code TRUST_ANCHOR PASS} (correctly pinned), {@code HASH_INTEGRITY PASS}, {@code SIGNATURE PASS},
 * {@code OVERALL: PASS}, exit 0, on BOTH files. The same held for a deny list
 * {@code {"scammer-x","vendor-z"}} versus {@code {"scammer-x,vendor-z"}}: an acta could display a deny
 * list the principal never signed. The product's central promise - "a signed acta cannot certify
 * something that did not happen" - did not hold.
 *
 * <p><b>THE FIX.</b> Every field is now emitted NETSTRING-STYLE: its UTF-8 byte length, a colon, then the
 * value ({@code 9:scammer-x}). A null is the single character {@code ~}, which no length-prefixed value
 * can produce, so {@code null} and {@code ""} are distinguishable. A set emits its ELEMENT COUNT as a
 * length-prefixed field followed by that many length-prefixed elements, so {@code {"a","b"}} renders
 * {@code 1:21:a1:b} and {@code {"a,b"}} renders {@code 1:13:a,b} - different byte strings. With a fixed
 * field count, this encoding is uniquely decodable by construction: a reader always knows exactly where
 * each value ends, whatever bytes the value contains - for every WELL-FORMED string. A string that is
 * not well-formed UTF-16 (an unpaired surrogate) is REFUSED rather than encoded, because the UTF-8
 * encoder would otherwise substitute {@code ?} for it and two different values would collide (finding N3
 * of the 2026-09-17 21:45 verification, fixed 2026-09-19; see {@link #field(StringBuilder, String)}).
 *
 * <p><b>THE PRIVACY CHANGES, folded into the SAME bump</b> (PRIVACY-DESIGN-v0 section 5.A, so the format
 * does not break twice while zero real customer actas exist):
 * <ul>
 *   <li><b>A1 {@code actaSalt}</b> - 256 random bits generated at ingest, the FIRST element of the facts,
 *       so the whole facts string is unguessable and {@code coreHash} stops being a dictionary-attackable
 *       commitment over a small field space.</li>
 *   <li><b>A2 sealed hash over the verdict DIGEST</b> - the third input to {@link #sealedHash} is now
 *       {@code SHA-256(canonicalVerdicts)}, not the verdict TEXT. Until v2, proving to an auditor that
 *       acta <i>i</i> was inside a published head required handing over the verdict text of every later
 *       acta, i.e. the amounts and counterparty ids of every later action.</li>
 *   <li><b>A3 {@code Verdict.code}</b> - a value-free token separate from the free-text detail, and both
 *       are inside the digest (see {@link Verdict}).</li>
 *   <li><b>A4 whole-second timestamps</b> - see {@link #toNotarySecond}.</li>
 *   <li><b>A5 named ledger identities</b> - {@link LedgerAccountRef} fields instead of one joined
 *       string.</li>
 *   <li><b>A6 {@code bodyErasedAt}</b> - a nullable field reserved now so the erasure mechanism (which
 *       waits for persistence) does not need a fourth bump.</li>
 * </ul>
 *
 * <p><b>Also inside the signed facts since v3:</b> {@code evidenceSource} (EVIDENCE-GRADE-POLICY ACTION
 * A4 - {@code CLIENT_SUPPLIED} vs {@code NOTARY_FETCHED}, so an {@code ATTESTED} grade can never be read
 * as "the rail told us directly"), and {@code clientActionRef} (the client's idempotency key, from the
 * SDK/MCP interface findings - it decides whether a retried submission is the same action, so it has to
 * be signed).
 *
 * <p><b>FORMAT VERSION.</b> Because the signed byte string changed, an acta produced by an earlier build
 * can no longer be re-hashed by this one. That is an explicit REFUSAL with a reason, never a silent
 * re-hash: every acta declares {@link #ACTA_FORMAT_VERSION}, the version is itself inside the signed
 * facts, and {@code ActaOfflineVerifier} / {@code ChainAuditor} refuse any other value (or a missing one,
 * which is exactly what a v1 beta-1 acta looks like) with {@code ACTA_FORMAT_UNSUPPORTED}. The signature
 * domain moves in lockstep, so a v2 signature can never be replayed onto a v3 message.
 */
public final class ActaCanonical {

    public static final String GENESIS_HASH = "0".repeat(64);

    /** The acta wire/hash format this build produces AND the only one it will verify.
     *  <ul>
     *    <li>v1 = the unversioned beta-1 format (2026-09-15); carries no {@code actaFormatVersion} at all
     *        and its signed facts omitted evidenceGrade, chainSeq and signatureAlgorithm.</li>
     *    <li>v2 = {@code agent-notary-acta/v2} (2026-09-17 16:15); signed those three, but its canonical
     *        encoding was the ambiguous pipe join - two different actas could share one signature.</li>
     *    <li>v3 = {@code agent-notary-acta/v3} (2026-09-17 20:25); uniquely decodable encoding plus the
     *        privacy fields, but its signed facts carried NO principalId on the mandate snapshot, so the
     *        mandate was never bound to the account the ledger effect debited, and no approver
     *        allow-list and no approval signature, so any string could approve anything.</li>
     *    <li>v4 = this one; the mandate snapshot principalId and approverAllowList and the approval
     *        signature are inside the signed facts.</li>
     *  </ul> */
    public static final String ACTA_FORMAT_VERSION = "agent-notary-acta/v4";

    /** The format this build REFUSES BY NAME, so the refusal message can be specific rather than
     *  generic. */
    public static final String SUPERSEDED_FORMAT_VERSION_V2 = "agent-notary-acta/v2";

    /** The second format this build REFUSES BY NAME (2026-09-22). v3 is not ambiguous the way v2 was;
     *  it is refused because its signed facts are SILENT on three things a v4 verdict depends on, and a
     *  silent field re-hashed under v4 rules would read as an empty allow-list and an absent principal
     *  without anyone being told the acta never carried them. */
    public static final String SUPERSEDED_FORMAT_VERSION_V3 = "agent-notary-acta/v3";

    /** Domain-separation prefix for the signed message, bumped in lockstep with the format version. */
    public static final String SIGNATURE_DOMAIN = "agent-notary:acta:v4:";

    /** Four-controls Run 1 (dec-189, 2026-09-25). An acta is sealed in v5 ONLY when its mandate snapshot
     *  declares at least one control field ({@link MandateSnapshot#declaresAnyControl()}); every other
     *  acta stays {@link #ACTA_FORMAT_VERSION} (v4), byte for byte. v5 = the v4 facts plus a tagged
     *  tail (the control fields of the snapshot and the notary's control observations), signed under
     *  its own domain {@link #SIGNATURE_DOMAIN_V5}. */
    public static final String ACTA_FORMAT_VERSION_V5 = "agent-notary-acta/v5";

    /** Signature domain for v5 actas: a v4 signature can never be replayed onto a v5 message. */
    public static final String SIGNATURE_DOMAIN_V5 = "agent-notary:acta:v5:";

    /** First element of the v5 facts tail, so the tail is self-describing inside the hashed string. */
    public static final String V5_CONTROLS_TAIL_TAG = "v5-controls";

    /** Four-controls Run 2 (N5): tag of the rolling-window segment, appended to the v5 tail ONLY when the
     *  snapshot declares a rolling window, so an N7-only v5 acta keeps its Run 1 bytes. */
    public static final String V5_ROLLING_WINDOW_TAIL_TAG = "v5-rolling-window";

    /** Four-controls Run 3 (N1): tag of the calendar-month segment, appended to the v5 tail (after the
     *  rolling-window segment, if any) ONLY when the snapshot declares a month cap, so N7-only and N5 v5
     *  actas keep their Run 1 / Run 2 bytes. */
    public static final String V5_MONTH_CAP_TAIL_TAG = "v5-month-cap";

    /** Four-controls Run 4 (N6): tag of the per-counterparty segment, appended to the v5 tail LAST (after the
     *  month-cap segment, if any) ONLY when the snapshot declares the per-counterparty cap, so N7, N5 and N1
     *  v5 actas keep their Run 1-3 bytes. */
    public static final String V5_COUNTERPARTY_CAP_TAIL_TAG = "v5-counterparty-cap";

    /** P3-F refusal receipts (2026-10-05): tag of the refusal segment, appended to the v5 tail LAST (after the
     *  per-counterparty segment, if any) ONLY when the acta carries refusal facts, so every earlier v5 byte
     *  string is unchanged. A refusal acta is always v5, whatever its mandate declares (plan v6 N23). */
    public static final String V5_REFUSAL_TAIL_TAG = "v5-refusal";

    /** T-FZ-01 A4 (verifier 2026-10-06): the named reason of the format gate for an acta whose {@code event.actionType}
     *  is "refusal" but that carries no {@code refusal} object. */
    public static final String REFUSAL_OBJECT_MISSING_CODE = "ACTA_REFUSAL_OBJECT_MISSING";

    /** The acta salt is 256 bits, rendered as 64 lowercase hex characters. */
    public static final int ACTA_SALT_BYTES = 32;

    /** {@code evidenceSource}: the notary is repeating what the CLIENT told it, in the same payload as
     *  the intent. This is the ONLY value the beta-2 ingest path can produce. */
    public static final String EVIDENCE_SOURCE_CLIENT_SUPPLIED = "CLIENT_SUPPLIED";

    /** {@code evidenceSource}: the notary itself fetched the confirmation from the rail. No beta-2 code
     *  path produces this yet; it exists in the FORMAT now so that the day a rail adapter lands, an acta
     *  can say so without a fourth format bump - and so a reader can tell the two apart today. */
    public static final String EVIDENCE_SOURCE_NOTARY_FETCHED = "NOTARY_FETCHED";

    private static final SecureRandom SALT_RANDOM = new SecureRandom();

    private ActaCanonical() {
    }

    /** A fresh 256-bit acta salt (PRIVACY-DESIGN change A1), lowercase hex. */
    public static String newActaSalt() {
        byte[] bytes = new byte[ACTA_SALT_BYTES];
        SALT_RANDOM.nextBytes(bytes);
        StringBuilder sb = new StringBuilder(ACTA_SALT_BYTES * 2);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }

    /**
     * The whole-second form of a notary timestamp (PRIVACY-DESIGN change A4).
     *
     * <p><b>It rounds UP, and that is deliberate - a stated deviation from the literal word "truncate" in
     * the privacy design, taken because truncating DOWN reopens a measured security hole.</b> The mandate
     * supersession guard (MR-3 form 3) depends on the notary's own clock reading never landing BEFORE an
     * amendment that really preceded the action. With {@code floor()}, an action received 400 ms after an
     * amendment reads as up to a full second BEFORE it, and the superseded version authorises it again -
     * the same-clock-tick race that {@code MandateSupersessionAdversarialTest} exists to keep closed,
     * widened from about 1 ms to 1 s. Rounding up preserves the ordering ({@code result >= input}), so an
     * action received after an amendment can never be timestamped before it. The privacy goal - no
     * sub-second fingerprint on the acta - is met identically either way.
     *
     * <p>The cost, stated: an action received in the last fraction of a second before a mandate's
     * {@code validFrom} can read as ON it (accepted up to 1 s early), and one received in the last
     * fraction before {@code validUntil} can read as AT it (refused up to 1 s early). Both are bounded by
     * one second, and the second one errs CLOSED.
     */
    public static Instant toNotarySecond(Instant instant) {
        if (instant == null) {
            return null;
        }
        Instant floor = instant.truncatedTo(ChronoUnit.SECONDS);
        return floor.equals(instant) ? floor : floor.plusSeconds(1);
    }

    /**
     * The attributes an acta DISPLAYS and must therefore SIGN. Grouped into one carrier rather than ten
     * more positional parameters, so a caller cannot silently transpose two of them;
     * {@link #canonicalFacts(ActaRecord)} builds it from a record, so the builder and every verifier
     * provably hash the same field list.
     *
     * @param approvalFirstUse notary-observed: was this approval id seen for the FIRST time at ingest?
     *                         (AV-2 single-use enforcement. An offline verifier cannot know this, so the
     *                         notary's observation is recorded AND signed.)
     * @param railTransactionFirstUse notary-observed: was this rail transaction id seen for the FIRST
     *                         time at ingest? (CC-1 / RM-3 idempotency; same reasoning.)
     * @param actaSalt 256 random bits generated at ingest (PRIVACY-DESIGN A1).
     * @param evidenceSource {@link #EVIDENCE_SOURCE_CLIENT_SUPPLIED} or
     *                         {@link #EVIDENCE_SOURCE_NOTARY_FETCHED} (EVIDENCE-GRADE ACTION A4).
     * @param bodyErasedAtOrNull when the record's body was erased under a retention/erasure duty;
     *                         {@code null} on every acta this build emits (PRIVACY-DESIGN A6).
     * @param clientActionRefOrNull the client's own idempotency key for this action, or {@code null}.
     */
    public record SignedAttributes(String actaFormatVersion, String evidenceGrade, long chainSeq,
                                   String signatureAlgorithm, boolean approvalFirstUse,
                                   boolean railTransactionFirstUse, String actaSalt,
                                   String evidenceSource, Instant bodyErasedAtOrNull,
                                   String clientActionRefOrNull) {
    }

    /** Builds the canonical facts string for an already-assembled record. This is the form every
     *  VERIFIER uses, so a verifier can never drift from the builder's field list. */
    public static String canonicalFacts(ActaRecord record) {
        return canonicalFacts(record.actaId(), record.notaryTimestamp(), record.railTimestampOrNull(),
                record.mandateSnapshot(), record.event(), record.railConfirmationOrNull(), record.approvalOrNull(),
                record.cumulativeDayTotalMinorIncludingThis(), record.ledgerEffect(), record.maxTimestampSkewSeconds(),
                new SignedAttributes(record.actaFormatVersion(), record.evidenceGrade(), record.chainSeq(),
                        record.signatureAlgorithm(), record.approvalFirstUse(), record.railTransactionFirstUse(),
                        record.actaSalt(), record.evidenceSource(), record.bodyErasedAt(),
                        record.clientActionRefOrNull()), record.counterpartyNewUnderMandate(),
                record.rollingWindowTotalMinorIncludingThis(), record.rollingWindowCountIncludingThis(),
                record.monthTotalMinorIncludingThis(), record.monthPeriodKey(),
                record.counterpartyPeriodTotalMinorIncludingThis(), record.counterpartyPeriodKey(), record.refusal());
    }

    /** The v4 form (no control observation). Emits the v5 tail only if {@code attributes} declares v5. */
    public static String canonicalFacts(String actaId, Instant notaryTimestamp, Instant railTimestampOrNull,
                                        MandateSnapshot mandate, ActionEventCore event, RailConfirmation railOrNull,
                                        HumanApproval approvalOrNull, long cumulativeDayTotalMinorIncludingThis,
                                        LedgerEffect ledgerEffect, long maxTimestampSkewSeconds,
                                        SignedAttributes attributes) {
        return canonicalFacts(actaId, notaryTimestamp, railTimestampOrNull, mandate, event, railOrNull,
                approvalOrNull, cumulativeDayTotalMinorIncludingThis, ledgerEffect, maxTimestampSkewSeconds,
                attributes, null);
    }

    /**
     * The full form. For a v4 acta the output is exactly the pre-2026-09-25 string (guarded by
     * {@code ControlFreeByteIdentityGoldenTest}). For a v5 acta ({@code attributes.actaFormatVersion()}
     * equal to {@link #ACTA_FORMAT_VERSION_V5}) a tail is appended AFTER every v4 field: the tag
     * {@link #V5_CONTROLS_TAIL_TAG}, the snapshot's {@code newCounterpartyRequiresApproval}, and the
     * notary-observed {@code counterpartyNewUnderMandate}. The tail is keyed on the declared format, so
     * {@link #formatRejectionReasonOrNull} is what refuses a v4 record carrying control fields (which
     * this method would not hash) and a v5 record missing them.
     */
    public static String canonicalFacts(String actaId, Instant notaryTimestamp, Instant railTimestampOrNull,
                                        MandateSnapshot mandate, ActionEventCore event, RailConfirmation railOrNull,
                                        HumanApproval approvalOrNull, long cumulativeDayTotalMinorIncludingThis,
                                        LedgerEffect ledgerEffect, long maxTimestampSkewSeconds,
                                        SignedAttributes attributes, Boolean counterpartyNewUnderMandateOrNull) {
        return canonicalFacts(actaId, notaryTimestamp, railTimestampOrNull, mandate, event, railOrNull,
                approvalOrNull, cumulativeDayTotalMinorIncludingThis, ledgerEffect, maxTimestampSkewSeconds,
                attributes, counterpartyNewUnderMandateOrNull, null, null);
    }

    /**
     * The full form since four-controls Run 2 (N5). Identical to the Run 1 form for every acta whose
     * snapshot declares no rolling window. When it declares one (v5 only), a second segment follows the
     * N7 tail: {@link #V5_ROLLING_WINDOW_TAIL_TAG}, the snapshot's {@code rollingWindowSeconds},
     * {@code rollingWindowMaxMinor}, {@code rollingWindowMaxCount}, then the notary-observed
     * {@code rollingWindowTotalMinorIncludingThis} and {@code rollingWindowCountIncludingThis}.
     */
    public static String canonicalFacts(String actaId, Instant notaryTimestamp, Instant railTimestampOrNull,
                                        MandateSnapshot mandate, ActionEventCore event, RailConfirmation railOrNull,
                                        HumanApproval approvalOrNull, long cumulativeDayTotalMinorIncludingThis,
                                        LedgerEffect ledgerEffect, long maxTimestampSkewSeconds,
                                        SignedAttributes attributes, Boolean counterpartyNewUnderMandateOrNull,
                                        Long rollingWindowTotalMinorIncludingThisOrNull,
                                        Integer rollingWindowCountIncludingThisOrNull) {
        return canonicalFacts(actaId, notaryTimestamp, railTimestampOrNull, mandate, event, railOrNull,
                approvalOrNull, cumulativeDayTotalMinorIncludingThis, ledgerEffect, maxTimestampSkewSeconds,
                attributes, counterpartyNewUnderMandateOrNull, rollingWindowTotalMinorIncludingThisOrNull,
                rollingWindowCountIncludingThisOrNull, null, null);
    }

    /**
     * The full form since four-controls Run 3 (N1, calendar month). Identical to the Run 2 form for every
     * acta whose snapshot declares no month cap. When it declares one (v5 only), a further segment follows:
     * {@link #V5_MONTH_CAP_TAIL_TAG}, the snapshot's {@code perMonthMaxMinor} and {@code capTimeZone}, then
     * the notary-observed {@code monthTotalMinorIncludingThis} and {@code monthPeriodKey}.
     */
    public static String canonicalFacts(String actaId, Instant notaryTimestamp, Instant railTimestampOrNull,
                                        MandateSnapshot mandate, ActionEventCore event, RailConfirmation railOrNull,
                                        HumanApproval approvalOrNull, long cumulativeDayTotalMinorIncludingThis,
                                        LedgerEffect ledgerEffect, long maxTimestampSkewSeconds,
                                        SignedAttributes attributes, Boolean counterpartyNewUnderMandateOrNull,
                                        Long rollingWindowTotalMinorIncludingThisOrNull,
                                        Integer rollingWindowCountIncludingThisOrNull,
                                        Long monthTotalMinorIncludingThisOrNull,
                                        String monthPeriodKeyOrNull) {
        return canonicalFacts(actaId, notaryTimestamp, railTimestampOrNull, mandate, event, railOrNull,
                approvalOrNull, cumulativeDayTotalMinorIncludingThis, ledgerEffect, maxTimestampSkewSeconds,
                attributes, counterpartyNewUnderMandateOrNull, rollingWindowTotalMinorIncludingThisOrNull,
                rollingWindowCountIncludingThisOrNull, monthTotalMinorIncludingThisOrNull, monthPeriodKeyOrNull,
                null, null);
    }

    /**
     * The full form since four-controls Run 4 (N6, per-counterparty cap). Identical to the Run 3 form for
     * every acta whose snapshot declares no per-counterparty cap. When it declares one (v5 only), a last
     * segment follows: {@link #V5_COUNTERPARTY_CAP_TAIL_TAG}, the snapshot's {@code perCounterpartyMaxMinor},
     * {@code perCounterpartyPeriod}, {@code perCounterpartyRollingSeconds} and {@code capTimeZone}, then the
     * notary-observed {@code counterpartyPeriodTotalMinorIncludingThis} and {@code counterpartyPeriodKey}.
     */
    public static String canonicalFacts(String actaId, Instant notaryTimestamp, Instant railTimestampOrNull,
                                        MandateSnapshot mandate, ActionEventCore event, RailConfirmation railOrNull,
                                        HumanApproval approvalOrNull, long cumulativeDayTotalMinorIncludingThis,
                                        LedgerEffect ledgerEffect, long maxTimestampSkewSeconds,
                                        SignedAttributes attributes, Boolean counterpartyNewUnderMandateOrNull,
                                        Long rollingWindowTotalMinorIncludingThisOrNull,
                                        Integer rollingWindowCountIncludingThisOrNull,
                                        Long monthTotalMinorIncludingThisOrNull,
                                        String monthPeriodKeyOrNull,
                                        Long counterpartyPeriodTotalMinorIncludingThisOrNull,
                                        String counterpartyPeriodKeyOrNull) {
        return canonicalFacts(actaId, notaryTimestamp, railTimestampOrNull, mandate, event, railOrNull,
                approvalOrNull, cumulativeDayTotalMinorIncludingThis, ledgerEffect, maxTimestampSkewSeconds,
                attributes, counterpartyNewUnderMandateOrNull, rollingWindowTotalMinorIncludingThisOrNull,
                rollingWindowCountIncludingThisOrNull, monthTotalMinorIncludingThisOrNull, monthPeriodKeyOrNull,
                counterpartyPeriodTotalMinorIncludingThisOrNull, counterpartyPeriodKeyOrNull, null);
    }

    /**
     * The full form since P3-F refusal receipts (2026-10-05). Identical to the Run 4 form for every acta that
     * carries no refusal facts. When it carries them (v5 only), a last segment follows:
     * {@link #V5_REFUSAL_TAIL_TAG}, then {@code code}, {@code attemptedAmountMinor}, {@code attemptedAsset} and
     * {@code ledgerEventRef}, so the refusal is inside the signed facts.
     */
    public static String canonicalFacts(String actaId, Instant notaryTimestamp, Instant railTimestampOrNull,
                                        MandateSnapshot mandate, ActionEventCore event, RailConfirmation railOrNull,
                                        HumanApproval approvalOrNull, long cumulativeDayTotalMinorIncludingThis,
                                        LedgerEffect ledgerEffect, long maxTimestampSkewSeconds,
                                        SignedAttributes attributes, Boolean counterpartyNewUnderMandateOrNull,
                                        Long rollingWindowTotalMinorIncludingThisOrNull,
                                        Integer rollingWindowCountIncludingThisOrNull,
                                        Long monthTotalMinorIncludingThisOrNull,
                                        String monthPeriodKeyOrNull,
                                        Long counterpartyPeriodTotalMinorIncludingThisOrNull,
                                        String counterpartyPeriodKeyOrNull,
                                        com.agentnotary.core.model.RefusalFacts refusalOrNull) {
        StringBuilder sb = new StringBuilder();

        // The salt goes FIRST (PRIVACY-DESIGN A1): everything after it is prefixed by 256 unguessable
        // bits, so the whole facts string cannot be reconstructed by guessing a small field space.
        field(sb, attributes.actaSalt());

        field(sb, actaId);
        field(sb, notaryTimestamp);
        field(sb, railTimestampOrNull);

        field(sb, mandate.mandateId());
        field(sb, mandate.version());
        // B09, 2026-09-22: WHOSE money this mandate governs. Inside the signed facts so the binding the
        // verifier checks against ledgerEffect.debitAccountRef cannot be edited on a stored file.
        field(sb, mandate.principalId());
        field(sb, mandate.perTransactionMaxMinor());
        field(sb, mandate.perDayMaxMinor());
        set(sb, mandate.allowedCurrencies());
        set(sb, mandate.counterpartyAllowList());
        set(sb, mandate.counterpartyDenyList());
        field(sb, mandate.approvalRequiredThresholdMinor() == null ? null
                : String.valueOf(mandate.approvalRequiredThresholdMinor()));
        // A18, 2026-09-22: WHO may give that approval. An allow-list outside the signed facts could be
        // widened on a stored acta after the fact, which is the same defect one level down.
        set(sb, mandate.approverAllowList());
        field(sb, mandate.validFrom());
        field(sb, mandate.validUntil());

        field(sb, event.actionType());
        field(sb, event.counterpartyId());
        field(sb, event.amountMinor());
        field(sb, event.currency());
        field(sb, event.railReference());
        field(sb, event.agentIntentHash());
        field(sb, event.occurredAt());

        field(sb, railOrNull == null ? null : railOrNull.railTransactionId());
        field(sb, railOrNull == null ? null : String.valueOf(railOrNull.amountMinor()));
        field(sb, railOrNull == null ? null : railOrNull.currency());
        field(sb, railOrNull == null ? null : railOrNull.counterpartyId());

        // AV-2: the approval's single-use id is hashed, so the id an acta claims to have consumed cannot
        // be swapped after the fact. AV-1: the approval's OWN declared binding is hashed too.
        field(sb, approvalOrNull == null ? null : approvalOrNull.approvalId());
        field(sb, approvalOrNull == null ? null : approvalOrNull.approverId());
        field(sb, approvalOrNull == null ? null : approvalOrNull.approvedAt());
        field(sb, approvalOrNull == null ? null : approvalOrNull.validUntil());
        field(sb, approvalOrNull == null ? null : approvalOrNull.mandateId());
        field(sb, approvalOrNull == null ? null : String.valueOf(approvalOrNull.mandateVersion()));
        field(sb, approvalOrNull == null ? null : approvalOrNull.counterpartyId());
        field(sb, approvalOrNull == null ? null : String.valueOf(approvalOrNull.amountMinor()));
        field(sb, approvalOrNull == null ? null : approvalOrNull.currency());
        // A18, 2026-09-22: the approver signature over their own approval.
        field(sb, approvalOrNull == null ? null : approvalOrNull.approvalSignatureBase64());

        field(sb, cumulativeDayTotalMinorIncludingThis);

        // PRIVACY-DESIGN A5: the ledger identities are three NAMED fields per leg, not one joined string.
        accountRef(sb, ledgerEffect.debitAccountRef());
        accountRef(sb, ledgerEffect.creditAccountRef());
        field(sb, ledgerEffect.debitPreBalanceMinor());
        field(sb, ledgerEffect.debitPostBalanceMinor());
        field(sb, ledgerEffect.creditPreBalanceMinor());
        field(sb, ledgerEffect.creditPostBalanceMinor());

        field(sb, maxTimestampSkewSeconds);

        // 2026-09-17 finding A: these DISPLAYED fields were outside the signature until v2.
        field(sb, attributes.actaFormatVersion());
        field(sb, attributes.evidenceGrade());
        field(sb, attributes.chainSeq());
        field(sb, attributes.signatureAlgorithm());
        field(sb, attributes.approvalFirstUse());
        field(sb, attributes.railTransactionFirstUse());

        // v3 additions.
        field(sb, attributes.evidenceSource());
        field(sb, attributes.bodyErasedAtOrNull());
        field(sb, attributes.clientActionRefOrNull());

        // v5 tail (four-controls Run 1). Never emitted for v4, so v4 facts are unchanged.
        if (ACTA_FORMAT_VERSION_V5.equals(attributes.actaFormatVersion())) {
            field(sb, V5_CONTROLS_TAIL_TAG);
            field(sb, mandate.newCounterpartyRequiresApproval() == null ? null
                    : String.valueOf(mandate.newCounterpartyRequiresApproval()));
            field(sb, counterpartyNewUnderMandateOrNull == null ? null
                    : String.valueOf(counterpartyNewUnderMandateOrNull));
            // N5 segment (four-controls Run 2): only when the window is declared, so N7-only v5 bytes hold.
            if (mandate.declaresRollingWindow()) {
                field(sb, V5_ROLLING_WINDOW_TAIL_TAG);
                field(sb, stringOrNull(mandate.rollingWindowSeconds()));
                field(sb, stringOrNull(mandate.rollingWindowMaxMinor()));
                field(sb, stringOrNull(mandate.rollingWindowMaxCount()));
                field(sb, stringOrNull(rollingWindowTotalMinorIncludingThisOrNull));
                field(sb, stringOrNull(rollingWindowCountIncludingThisOrNull));
            }
            // N1 segment (four-controls Run 3): only when the month cap is declared, so N7/N5 v5 bytes hold.
            if (mandate.declaresMonthCap()) {
                field(sb, V5_MONTH_CAP_TAIL_TAG);
                field(sb, stringOrNull(mandate.perMonthMaxMinor()));
                field(sb, mandate.capTimeZone());
                field(sb, stringOrNull(monthTotalMinorIncludingThisOrNull));
                field(sb, monthPeriodKeyOrNull);
            }
            // N6 segment (four-controls Run 4): only when the per-counterparty cap is declared, after N1 (the
            // P3-F refusal segment, when present, now follows it), so
            // N7/N5/N1 v5 bytes hold. The zone is repeated here so an N6-only calendar cap signs its zone.
            if (mandate.declaresCounterpartyCap()) {
                field(sb, V5_COUNTERPARTY_CAP_TAIL_TAG);
                field(sb, stringOrNull(mandate.perCounterpartyMaxMinor()));
                field(sb, mandate.perCounterpartyPeriod());
                field(sb, stringOrNull(mandate.perCounterpartyRollingSeconds()));
                field(sb, mandate.capTimeZone());
                field(sb, stringOrNull(counterpartyPeriodTotalMinorIncludingThisOrNull));
                field(sb, counterpartyPeriodKeyOrNull);
            }
            // P3-F refusal segment (2026-10-05): only when the acta carries refusal facts, LAST, so every
            // earlier v5 byte string holds.
            if (refusalOrNull != null) {
                field(sb, V5_REFUSAL_TAIL_TAG);
                field(sb, refusalOrNull.code());
                field(sb, String.valueOf(refusalOrNull.attemptedAmountMinor()));
                field(sb, refusalOrNull.attemptedAsset());
                field(sb, refusalOrNull.ledgerEventRef());
            }
        }

        return sb.toString();
    }

    public static String coreHash(String canonicalFacts) {
        return sha256Hex(canonicalFacts);
    }

    /**
     * The canonical verdict string. Each verdict contributes FOUR length-prefixed fields - rule, PASS or
     * FAIL, {@link Verdict#code()} and {@link Verdict#detail()} - so the same ambiguity that broke the
     * facts encoding cannot be reintroduced here through a colon inside a detail string.
     */
    public static String canonicalVerdicts(List<Verdict> verdicts) {
        List<Verdict> sorted = verdicts.stream().sorted(Comparator.comparing(Verdict::rule)).toList();
        StringBuilder sb = new StringBuilder();
        field(sb, sorted.size());
        for (Verdict v : sorted) {
            field(sb, v.rule());
            field(sb, v.pass() ? "PASS" : "FAIL");
            field(sb, v.code());
            field(sb, v.detail());
        }
        return sb.toString();
    }

    /** PRIVACY-DESIGN change A2: what the sealed hash actually commits to. Publishing or walking a chain
     *  now discloses a digest, never the verdict text (which carries amounts and counterparty ids). */
    public static String canonicalVerdictsDigest(List<Verdict> verdicts) {
        return sha256Hex(canonicalVerdicts(verdicts));
    }

    /**
     * @param canonicalVerdictsDigest MUST be the 64-hex output of {@link #canonicalVerdictsDigest}, not
     *        the verdict text. Checked rather than trusted: passing the raw text here would silently
     *        rebuild the v2 behaviour this bump exists to remove, and nothing else would notice.
     */
    public static String sealedHash(String previousHash, String coreHash, String canonicalVerdictsDigest) {
        if (canonicalVerdictsDigest == null || !canonicalVerdictsDigest.matches("[0-9a-f]{64}")) {
            throw new IllegalArgumentException("sealedHash's third input must be the 64-hex SHA-256 of the "
                    + "canonical verdicts (PRIVACY-DESIGN A2), not the verdict text. Use "
                    + "ActaCanonical.canonicalVerdictsDigest(verdicts).");
        }
        StringBuilder sb = new StringBuilder();
        field(sb, previousHash);
        field(sb, coreHash);
        field(sb, canonicalVerdictsDigest);
        return sha256Hex(sb.toString());
    }

    public static byte[] signatureMessage(String sealedHash) {
        return (SIGNATURE_DOMAIN + sealedHash).getBytes(StandardCharsets.UTF_8);
    }

    /** Format-aware form: the v5 domain for a v5 acta, the v4 domain for everything else (so every
     *  pre-existing caller's behaviour for v4 and older records is unchanged). */
    public static byte[] signatureMessage(String actaFormatVersion, String sealedHash) {
        String domain = ACTA_FORMAT_VERSION_V5.equals(actaFormatVersion) ? SIGNATURE_DOMAIN_V5 : SIGNATURE_DOMAIN;
        return (domain + sealedHash).getBytes(StandardCharsets.UTF_8);
    }

    /** {@code null} when the record's declared format is the one this build signs and verifies;
     *  otherwise a caller-printable reason why it is refused. An unknown format is never re-hashed. */
    public static String formatRejectionReasonOrNull(ActaRecord record) {
        String declared = record.actaFormatVersion();
        if (declared == null || declared.isBlank()) {
            return "ACTA_FORMAT_UNSUPPORTED: this acta declares no format version. It was produced by the "
                    + "pre-2026-09-17 beta-1 build (v1), whose signed facts did NOT cover evidenceGrade, "
                    + "chainSeq or signatureAlgorithm, so re-hashing it here would silently accept a weaker "
                    + "guarantee. Re-notarize the action with this build (expected format "
                    + ACTA_FORMAT_VERSION + ").";
        }
        if (SUPERSEDED_FORMAT_VERSION_V2.equals(declared)) {
            return "ACTA_FORMAT_UNSUPPORTED: this acta declares format " + SUPERSEDED_FORMAT_VERSION_V2
                    + ", whose canonical encoding joined unescaped field values with '|' and is therefore "
                    + "NOT UNIQUELY DECODABLE: two semantically different actas could share one coreHash, "
                    + "one sealed hash and one signature (measured 2026-09-17). A "
                    + SUPERSEDED_FORMAT_VERSION_V2 + " signature proves less than it appears to, so it is "
                    + "refused rather than re-checked. Re-notarize the action with this build (expected "
                    + "format " + ACTA_FORMAT_VERSION + ").";
        }
        if (SUPERSEDED_FORMAT_VERSION_V3.equals(declared)) {
            return "ACTA_FORMAT_UNSUPPORTED: this acta declares format " + SUPERSEDED_FORMAT_VERSION_V3
                    + ", whose signed facts did NOT cover the mandate principalId, the mandate "
                    + "approverAllowList or the approval signature. A " + SUPERSEDED_FORMAT_VERSION_V3
                    + " acta therefore cannot answer whose money moved, or who was allowed to approve "
                    + "this, at all: measured 2026-09-22, a v3 acta debited principal someone-else "
                    + "under a mandate registered to another principal and verified OVERALL=PASS. "
                    + "Re-notarize the action with this build (expected format " + ACTA_FORMAT_VERSION + ").";
        }
        boolean v4 = ACTA_FORMAT_VERSION.equals(declared);
        boolean v5 = ACTA_FORMAT_VERSION_V5.equals(declared);
        if (!v4 && !v5) {
            return "ACTA_FORMAT_UNSUPPORTED: acta declares format " + declared + " but this build signs and "
                    + "verifies " + ACTA_FORMAT_VERSION + " and " + ACTA_FORMAT_VERSION_V5 + " only. "
                    + "Re-notarize the action with this build.";
        }
        // T-FZ-01 A4 (verifier 2026-10-06): an acta whose event is a refusal carries the refusal object, whatever it
        // declares. Refusal facts are signed only in the v5 tail; a refusal event without them is a receipt that does
        // not say WHAT was refused, and under a four-controls mandate the control checks below would let it through
        // to the signature alone. Named, and checked before any control reasoning.
        if (record.event() != null
                && com.agentnotary.core.model.RefusalFacts.ACTION_TYPE.equals(record.event().actionType())
                && record.refusal() == null) {
            return "ACTA_FORMAT_UNSUPPORTED: " + REFUSAL_OBJECT_MISSING_CODE + ": this acta's event is a refusal "
                    + "(actionType \"refusal\") but the acta carries no refusal object (code, attemptedAmountMinor, "
                    + "attemptedAsset, ledgerEventRef). A refusal receipt says WHAT was refused only through that object, "
                    + "and it is signed only in the " + ACTA_FORMAT_VERSION_V5 + " tail, so the record is refused rather "
                    + "than re-hashed without it.";
        }
        // Four-controls Run 1: the v5 tail is hashed only when the record declares v5, so the pairing
        // format <-> control fields is checked HERE, before any re-hash.
        // Run 2 (N5): each declared control must carry exactly its own observation(s), and nothing else.
        MandateSnapshot snapshot = record.mandateSnapshot();
        boolean snapshotDeclaresControl = snapshot != null && snapshot.declaresAnyControl();
        boolean n7Declared = snapshot != null && snapshot.newCounterpartyRequiresApproval() != null;
        boolean n7Observed = record.counterpartyNewUnderMandate() != null;
        boolean rollingDeclared = snapshot != null && snapshot.declaresRollingWindow();
        boolean rollingTotalObserved = record.rollingWindowTotalMinorIncludingThis() != null;
        boolean rollingCountObserved = record.rollingWindowCountIncludingThis() != null;
        // Run 3 (N1): the month cap carries its total and its period key, both or neither.
        boolean monthDeclared = snapshot != null && snapshot.declaresMonthCap();
        boolean monthTotalObserved = record.monthTotalMinorIncludingThis() != null;
        boolean monthKeyObserved = record.monthPeriodKey() != null;
        // Run 4 (N6): the per-counterparty cap carries its total, plus its period key iff CALENDAR_MONTH.
        boolean counterpartyCapDeclared = snapshot != null && snapshot.declaresCounterpartyCap();
        boolean counterpartyCalendar = counterpartyCapDeclared && snapshot.declaresCounterpartyCalendarPeriod();
        boolean counterpartyTotalObserved = record.counterpartyPeriodTotalMinorIncludingThis() != null;
        boolean counterpartyKeyObserved = record.counterpartyPeriodKey() != null;
        boolean carriesObservation = n7Observed || rollingTotalObserved || rollingCountObserved
                || monthTotalObserved || monthKeyObserved || counterpartyTotalObserved || counterpartyKeyObserved;
        if (v4 && (snapshotDeclaresControl || carriesObservation)) {
            return "ACTA_FORMAT_UNSUPPORTED: this acta declares " + ACTA_FORMAT_VERSION + " but carries "
                    + "four-controls fields (newCounterpartyRequiresApproval / counterpartyNewUnderMandate / "
                    + "rollingWindow* / perMonthMaxMinor / capTimeZone / month* / perCounterparty* / "
                    + "counterpartyPeriod*), "
                    + "which " + ACTA_FORMAT_VERSION + " never signs. Those bytes are covered by no hash and "
                    + "no signature, so the record is refused rather than re-hashed without them.";
        }
        boolean pairingHolds = n7Declared == n7Observed
                && rollingDeclared == rollingTotalObserved && rollingDeclared == rollingCountObserved
                && monthDeclared == monthTotalObserved && monthDeclared == monthKeyObserved
                && counterpartyCapDeclared == counterpartyTotalObserved && counterpartyCalendar == counterpartyKeyObserved;
        if (v5 && (rollingDeclared || monthDeclared || counterpartyCapDeclared) && !pairingHolds) {
            return "ACTA_FORMAT_UNSUPPORTED: this acta declares " + ACTA_FORMAT_VERSION_V5 + " but its control "
                    + "tail does not match its snapshot (a declared rolling window needs both "
                    + "rollingWindowTotalMinorIncludingThis and rollingWindowCountIncludingThis; a declared "
                    + "month cap needs both monthTotalMinorIncludingThis and monthPeriodKey; a declared "
                    + "per-counterparty cap needs counterpartyPeriodTotalMinorIncludingThis, plus "
                    + "counterpartyPeriodKey iff its period is CALENDAR_MONTH; a declared "
                    + "newCounterpartyRequiresApproval needs counterpartyNewUnderMandate; an undeclared control "
                    + "carries no observation). A " + ACTA_FORMAT_VERSION_V5 + " acta like that is not one this "
                    + "build ever emits.";
        }
        // P3-F refusal receipts (2026-10-05, verifier v6-delta N30). Refusal facts are signed only in the v5 tail
        // and only for a well-formed refusal event; any other record carrying them is not one this build emits.
        boolean isRefusal = com.agentnotary.core.model.RefusalFacts.isRefusal(record.event(), record.refusal());
        if (record.refusal() != null && !(v5 && isRefusal)) {
            return "ACTA_FORMAT_UNSUPPORTED: this acta carries refusal facts but is not an " + ACTA_FORMAT_VERSION_V5
                    + " acta whose event is a well-formed refusal (actionType \"refusal\", amountMinor 0, "
                    + "attemptedAmountMinor >= 1, non-empty code, attemptedAsset and ledgerEventRef). "
                    + "Refusal facts are signed only there, so the record is refused rather than re-hashed without them.";
        }
        // NARROW exemption: a refusal under a control-free mandate is v5 (plan v6 N23) with no control tail. A
        // control-free v5 acta that is NOT a refusal still falls through to the refusal below (plant iii).
        boolean controlFreeRefusal = isRefusal && !snapshotDeclaresControl && !carriesObservation;
        if (v5 && !(snapshotDeclaresControl && carriesObservation && pairingHolds) && !controlFreeRefusal) {
            return "ACTA_FORMAT_UNSUPPORTED: this acta declares " + ACTA_FORMAT_VERSION_V5 + " but lacks its "
                    + "control tail (the mandate snapshot must declare newCounterpartyRequiresApproval=true "
                    + "and the record must carry counterpartyNewUnderMandate). A " + ACTA_FORMAT_VERSION_V5
                    + " acta without its tail is not one this build ever emits.";
        }
        return null;
    }

    // ---------------------------------------------------------------------------------------------
    // The uniquely decodable encoding (open items O1 and O2).
    // ---------------------------------------------------------------------------------------------

    /** The refusal token for a string that is not well-formed UTF-16 (open item N3, 2026-09-19). */
    public static final String MALFORMED_STRING_CODE = "CANONICAL_STRING_MALFORMED";

    /**
     * Emits one value as {@code <UTF-8 byte length>:<value>}, or the single byte {@code ~} for null.
     * Package-visible so a test can assert the encoding directly instead of only through a hash.
     *
     * <p><b>FIXED 2026-09-19 (fresh-context verification of 2026-09-17 21:45, finding N3 / attack V6).</b>
     * {@code String.getBytes(UTF_8)} silently REPLACES an unpaired UTF-16 surrogate with the byte
     * {@code 0x3F} ({@code ?}), so a lone high surrogate, a lone low surrogate and the literal {@code ?}
     * all encoded to {@code 1:?} - three different Java strings, one identical {@code coreHash}, one
     * sealed hash, one signature. Measured on this exact function. UTF-8 is injective over WELL-FORMED
     * strings only, so the encoding now REFUSES an ill-formed one by name instead of changing its value:
     * over everything it accepts it is injective again. Every caller (builder, offline verifier, chain
     * auditor, the ingest guards) fails closed on that refusal.
     *
     * @throws IllegalArgumentException {@value #MALFORMED_STRING_CODE} when {@code value} contains an
     *         unpaired surrogate.
     */
    private static String stringOrNull(Object value) {
        return value == null ? null : String.valueOf(value);
    }

    static void field(StringBuilder sb, String value) {
        if (value == null) {
            sb.append('~');
            return;
        }
        if (!isWellFormedUtf16(value)) {
            throw new IllegalArgumentException(MALFORMED_STRING_CODE + ": a value contains an unpaired UTF-16 "
                    + "surrogate, which the UTF-8 encoder would silently replace with '?' and so make two "
                    + "different values hash identically. The value is refused, not encoded.");
        }
        sb.append(value.getBytes(StandardCharsets.UTF_8).length).append(':').append(value);
    }

    /** {@code true} when every UTF-16 surrogate in {@code value} is part of a high-low pair, i.e. the
     *  string denotes a sequence of Unicode scalar values and UTF-8 can encode it without substitution.
     *  Public so the ingest boundary can refuse the same class of input the canonical form refuses. */
    public static boolean isWellFormedUtf16(String value) {
        if (value == null) {
            return true;
        }
        int n = value.length();
        for (int i = 0; i < n; i++) {
            char c = value.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= n || !Character.isLowSurrogate(value.charAt(i + 1))) {
                    return false;
                }
                i++;
            } else if (Character.isLowSurrogate(c)) {
                return false;
            }
        }
        return true;
    }

    static void field(StringBuilder sb, long value) {
        field(sb, Long.toString(value));
    }

    static void field(StringBuilder sb, int value) {
        field(sb, Integer.toString(value));
    }

    static void field(StringBuilder sb, boolean value) {
        field(sb, Boolean.toString(value));
    }

    static void field(StringBuilder sb, Instant value) {
        field(sb, value == null ? null : value.toString());
    }

    /** Emits a set as its ELEMENT COUNT followed by that many length-prefixed elements, sorted. This is
     *  what makes {@code {"a","b"}} and {@code {"a,b"}} different byte strings (attack N10). */
    static void set(StringBuilder sb, Set<String> values) {
        if (values == null) {
            sb.append('~');
            return;
        }
        List<String> sorted = values.stream().sorted().collect(Collectors.toList());
        field(sb, sorted.size());
        for (String v : sorted) {
            field(sb, v);
        }
    }

    private static void accountRef(StringBuilder sb, LedgerAccountRef ref) {
        if (ref == null) {
            sb.append('~');
            return;
        }
        field(sb, ref.scope());
        field(sb, ref.idRef());
        field(sb, ref.currency());
    }

    /** The v3 encoding of one value, as a standalone string. Exposed for tests and for any future
     *  artefact (e.g. the daily head) that needs the same unambiguous framing. */
    public static String encodeField(String value) {
        StringBuilder sb = new StringBuilder();
        field(sb, value);
        return sb.toString();
    }

    public static String sha256Hex(String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(64);
            for (byte b : digest) {
                sb.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }
}
