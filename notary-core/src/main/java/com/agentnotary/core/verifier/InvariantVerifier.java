package com.agentnotary.core.verifier;

import com.agentnotary.core.ledger.LedgerAccountRef;
import com.agentnotary.core.ledger.LedgerEffect;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.HumanApproval;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.model.RailConfirmation;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * The six deterministic invariants (ACTA-SPEC-v0.md section 4). No model is involved anywhere in this
 * class: every method is a pure function of its arguments, which is what makes an acta re-derivable
 * offline by a third party (see {@code acta-verify-cli}).
 *
 * <p>Each method returns exactly one {@link Verdict} per invariant name, so an acta always carries
 * exactly six verdicts (never more, never fewer); the SPECIFIC failing sub-rule (e.g. which mandate
 * clause) is named in {@link Verdict#detail()}, not by inventing a seventh rule name.
 */
public final class InvariantVerifier {

    public static final String MONEY_CONSERVATION = "MONEY_CONSERVATION";
    public static final String NO_OVERDRAFT = "NO_OVERDRAFT";
    public static final String MANDATE_RESPECTED = "MANDATE_RESPECTED";
    public static final String APPROVAL_VALID = "APPROVAL_VALID";
    public static final String RAIL_MATCH = "RAIL_MATCH";
    public static final String CHAIN_CONTINUITY = "CHAIN_CONTINUITY";

    /** {@link #MANDATE_RESPECTED} sub-rule (finding B09, 2026-09-22): the account this record debited is
     *  not the account the cited mandate was granted over. */
    public static final String PRINCIPAL_NOT_BOUND_TO_MANDATE = "PRINCIPAL_NOT_BOUND_TO_MANDATE";

    /** {@link #APPROVAL_VALID} sub-rule (finding A18, 2026-09-22): the approver is not on the mandate
     *  approver allow-list. An EMPTY allow-list authorises nobody. */
    public static final String APPROVAL_APPROVER_NOT_AUTHORIZED = "APPROVAL_APPROVER_NOT_AUTHORIZED";

    /** {@link #APPROVAL_VALID} sub-rule (finding A18, 2026-09-22): the approval carries no signature. */
    public static final String APPROVAL_SIGNATURE_MISSING = "APPROVAL_SIGNATURE_MISSING";

    /** {@link #APPROVAL_VALID} sub-rule (finding A19, 2026-09-22): the approval states no end to its own
     *  validity, so it would never expire. */
    public static final String APPROVAL_VALIDITY_WINDOW_MISSING = "APPROVAL_VALIDITY_WINDOW_MISSING";

    /** {@link #APPROVAL_VALID} sub-rule, N7 "destinatario nuevo" (four-controls Run 1, dec-189,
     *  2026-09-25): the mandate declares {@code newCounterpartyRequiresApproval}, the notary observed
     *  that this counterparty is NEW under the mandate (no earlier acta for the same mandate id and
     *  principal naming it passed both MANDATE_RESPECTED and APPROVAL_VALID), and no approval was
     *  supplied. Witness mode: the acta is still signed and the ledger still posts; this is a FAIL
     *  verdict, never a refusal. Not a seventh rule: a sub-code of APPROVAL_VALID. */
    public static final String APPROVAL_MISSING_NEW_COUNTERPARTY = "APPROVAL_MISSING_NEW_COUNTERPARTY";

    /** {@link #MANDATE_RESPECTED} sub-rule, N5 "tope movil de velocidad" (four-controls Run 2, dec-189,
     *  2026-09-25): the sum of the positive amounts this notary witnessed for the same normalised
     *  principal, mandate id (any version) and currency, received in the window
     *  {@code (receivedAt - rollingWindowSeconds, receivedAt]} and including this action, exceeds
     *  {@code rollingWindowMaxMinor}. The window is keyed by the notary clock, never by the client's
     *  {@code occurredAt}, and has no calendar reset. Witness mode: recorded FAIL, never a refusal.
     *  Checked after {@code PER_DAY_MAX_EXCEEDED}, so every earlier first-failing clause is unchanged. */
    public static final String ROLLING_WINDOW_MAX_EXCEEDED = "ROLLING_WINDOW_MAX_EXCEEDED";

    /** {@link #MANDATE_RESPECTED} sub-rule, N5 count leg: the number of positive-amount actions in the same
     *  window and bucket, including this one, exceeds {@code rollingWindowMaxCount}. Checked after
     *  {@link #ROLLING_WINDOW_MAX_EXCEEDED}. Witness mode: recorded FAIL, never a refusal. */
    public static final String ROLLING_WINDOW_COUNT_EXCEEDED = "ROLLING_WINDOW_COUNT_EXCEEDED";

    /** {@link #MANDATE_RESPECTED} sub-rule, N1 "tope por periodo", calendar month only (four-controls Run 3,
     *  dec-189, 2026-09-25): the sum of the positive amounts this notary witnessed for the same normalised
     *  principal, mandate id (any version) and currency, whose notary receive time falls in the same calendar
     *  month as this action in the mandate's declared {@code capTimeZone}, including this action, exceeds
     *  {@code perMonthMaxMinor}. Keyed by the notary clock, never the client's {@code occurredAt}. Checked
     *  after the rolling-window codes. Witness mode: recorded FAIL, never a refusal. */
    public static final String PER_MONTH_MAX_EXCEEDED = "PER_MONTH_MAX_EXCEEDED";

    /** {@link #MANDATE_RESPECTED} sub-rule, N6 "tope acumulado por destinatario" (four-controls Run 4, dec-189,
     *  2026-09-25): the sum of the positive amounts this notary witnessed for the same normalised principal,
     *  mandate id (any version), currency AND normalised counterparty over the mandate's declared period
     *  (calendar month in {@code capTimeZone}, or a rolling window of {@code perCounterpartyRollingSeconds}),
     *  including this action, exceeds {@code perCounterpartyMaxMinor}. Keyed by the notary clock, never the
     *  client's {@code occurredAt}. Checked LAST, after the calendar-month code. Witness mode: recorded FAIL,
     *  never a refusal. */
    public static final String PER_COUNTERPARTY_MAX_EXCEEDED = "PER_COUNTERPARTY_MAX_EXCEEDED";

    /** N1 month key recorded in the acta: the calendar month of {@code receivedAt} in {@code capTimeZone}, then
     *  {@code @}, then the declared zone string as registered (for example
     *  {@code 2026-09@America/Argentina/Buenos_Aires}). Throws {@link java.time.DateTimeException} for a zone
     *  that registration would have refused. */
    public static String monthPeriodKey(Instant receivedAt, String capTimeZone) {
        return java.time.YearMonth.from(receivedAt.atZone(java.time.ZoneId.of(capTimeZone))) + "@" + capTimeZone;
    }

    /**
     * The rule name a FRESHLY BUILT acta carries in place of {@link #CHAIN_CONTINUITY} (open item O8 of
     * the 2026-09-17 17:10 independent verification).
     *
     * <p>Beta-1 and the v2 format stored a {@code CHAIN_CONTINUITY} verdict with {@code pass=true} on
     * every acta, whose detail said in words that no chain check had been performed. A human reading the
     * detail was not fooled; a MACHINE was, because {@code ActaRecord.allPass()} - and any integration
     * that computes "all six invariants passed" by ANDing {@code verdicts[].pass} - read {@code true}
     * for a check that never ran. Renaming the stored verdict makes that machine-detectable without
     * flipping an honest acta to {@code allPass=false}: an integration that checks for the SIX canonical
     * rule names now finds {@code CHAIN_CONTINUITY} ABSENT and has to go and get it
     * ({@code ChainAuditor.audit} server-side, or the offline verifier with the preceding acta).
     *
     * <p>The offline verifier and the chain auditor still emit a REAL, recomputed
     * {@link #CHAIN_CONTINUITY} verdict, so the name only ever appears on a check that was performed.
     */
    public static final String CHAIN_CONTINUITY_UNVERIFIED = "CHAIN_CONTINUITY_UNVERIFIED";

    /** The six canonical invariant rule names, in ACTA-SPEC-v0.md section 4 order. Public so a consumer
     *  can enumerate what a FULLY verified acta must contain rather than trusting a boolean AND. */
    public static final java.util.List<String> CANONICAL_RULES = java.util.List.of(
            MONEY_CONSERVATION, NO_OVERDRAFT, MANDATE_RESPECTED, APPROVAL_VALID, RAIL_MATCH, CHAIN_CONTINUITY);

    /** Largest plausible gap between the rail's own confirmation timestamp and the action it claims to
     *  settle (RM-6 / open item O9). Deliberately generous: rails batch and back-date, so this is a
     *  gross-implausibility guard, not a latency budget. */
    public static final long MAX_RAIL_TIMESTAMP_GAP_SECONDS = Duration.ofDays(7).toSeconds();

    private InvariantVerifier() {
    }

    /**
     * The ONE identifier normaliser used everywhere an identifier is COMPARED (deny/allow lists here,
     * ledger account keys and cadence bucket keys in {@code ActaStore}). Deliberately a single shared
     * function: two normalisers that drift apart reopen exactly the hole this closes.
     *
     * <p>FIXED 2026-09-17 (independent verification, defects MR-6 and OD-7). Measured on beta-1: with
     * {@code scammer-x} on the deny list, paying {@code Scammer-X} and {@code " scammer-x"} both PASSED,
     * and one principal spelled two ways got two independent shadow balances.
     *
     * <p><b>HARDENED 2026-09-17 20:25 (open item O3, attack N1a/N1b).</b> {@code String.trim()} strips
     * only characters {@code <= U+0020}, so with {@code scammer-x} on the deny list an NBSP-padded
     * ({@code U+00A0}), ideographic-space-padded ({@code U+3000}) or zero-width-space-suffixed
     * ({@code U+200B}) spelling of the SAME entity measured {@code allPass=true} on the hardened beta-1
     * tree. Three further spellings (fullwidth {@code ｓｃａｍｍｅｒ-ｘ}, the {@code U+2010} hyphen, and a
     * Cyrillic homoglyph) also passed and the verifier ABSTAINED on them because ACTA-SPEC pinned no
     * normal form. The normal form is now pinned, here and in the ACTA-SPEC addendum of 2026-09-17:
     *
     * <ol>
     *   <li><b>NFKC</b> compatibility composition - folds fullwidth {@code ｓｃａｍｍｅｒ-ｘ} onto
     *       {@code scammer-x} and the ideographic space onto a plain space;</li>
     *   <li><b>strip every Unicode whitespace and format character</b> - {@code Character.isWhitespace},
     *       {@code Character.isSpaceChar} (which covers NBSP {@code U+00A0} and {@code U+2007}, neither
     *       of which {@code isWhitespace} reports) and general category {@code Cf} (which covers
     *       {@code U+200B..U+200F}, {@code U+2060} and {@code U+FEFF});</li>
     *   <li><b>case-fold</b> with {@code Locale.ROOT}.</li>
     * </ol>
     *
     * <p>DELIBERATELY NOT folded, and therefore still two different identifiers: the {@code U+2010}
     * HYPHEN vs the ASCII {@code U+002D} HYPHEN-MINUS (NFKC does not unify them), and Cyrillic
     * {@code х} vs Latin {@code x} (a homoglyph, not a compatibility equivalent). Collapsing homoglyphs
     * is a confusable-skeleton problem, not a normalisation one; doing it here would silently merge two
     * genuinely distinct legal entities. It stays an OPEN item and is disclosed in README Limits.
     */
    public static String normalizeId(String id) {
        if (id == null) {
            return null;
        }
        String nfkc = java.text.Normalizer.normalize(id, java.text.Normalizer.Form.NFKC);
        StringBuilder sb = new StringBuilder(nfkc.length());
        nfkc.codePoints().forEach(cp -> {
            if (!isStrippable(cp)) {
                sb.appendCodePoint(cp);
            }
        });
        return sb.toString().toLowerCase(Locale.ROOT);
    }

    /** Package-visible so a test can fire it on BOTH sides (a character that is stripped and one that is
     *  kept) instead of only observing the stripping branch. */
    static boolean isStrippable(int codePoint) {
        return Character.isWhitespace(codePoint)
                || Character.isSpaceChar(codePoint)
                || Character.getType(codePoint) == Character.FORMAT;
    }

    private static Set<String> normalizeAll(Set<String> ids) {
        if (ids == null || ids.isEmpty()) {
            return Set.of();
        }
        return ids.stream().map(InvariantVerifier::normalizeId).collect(Collectors.toUnmodifiableSet());
    }

    /**
     * Invariant 1: the record's two ledger legs balance AND the movement is the one the action DECLARED.
     *
     * <p><b>FIXED 2026-09-17 (independent verification, finding D).</b> The old two-argument form was a
     * DECORATIVE safeguard: {@code LedgerBook.post} sets {@code debitPost = debitPre - amount} and
     * {@code creditPost = creditPre + amount}, and {@code LedgerEffect} derives both totals from exactly
     * those numbers, so they were equal BY CONSTRUCTION for every acta the system could produce -
     * measured {@code [true x 7]} over seven hostile amounts, i.e. structurally PINNED, an instrument
     * that could only ever return one answer. Nothing compared the ledger effect to
     * {@code event.amountMinor()}, so an acta declaring {@code amountMinor=100} while its effect moved
     * 100,000,000 verified {@code OVERALL: PASS} (case MC-8). The check is now BOUND to the action:
     *
     * <ul>
     *   <li>the two legs must still balance ({@code DEBIT_CREDIT_MISMATCH}), and</li>
     *   <li>the amount that moved must equal the declared amount when that amount is positive, or be
     *       exactly zero when the declared amount is non-positive (a non-positive amount is refused
     *       before it reaches the ledger by the OD-2 gate, so no movement is the correct expectation) -
     *       otherwise {@code LEDGER_EFFECT_NOT_BOUND_TO_ACTION}.</li>
     * </ul>
     *
     * @param declaredAmountMinor the action's own {@code amountMinor}.
     */
    public static Verdict moneyConservation(long debitTotalMinor, long creditTotalMinor, long declaredAmountMinor) {
        if (debitTotalMinor != creditTotalMinor) {
            return Verdict.fail(MONEY_CONSERVATION, "DEBIT_CREDIT_MISMATCH",
                    "DEBIT_CREDIT_MISMATCH: debit total " + debitTotalMinor + " != credit total " + creditTotalMinor);
        }
        long expectedMovement = Math.max(declaredAmountMinor, 0L);
        if (debitTotalMinor != expectedMovement) {
            return Verdict.fail(MONEY_CONSERVATION, "LEDGER_EFFECT_NOT_BOUND_TO_ACTION",
                    "LEDGER_EFFECT_NOT_BOUND_TO_ACTION: the action declares amountMinor " + declaredAmountMinor
                            + " but this record's ledger effect moves " + debitTotalMinor
                            + " (expected " + expectedMovement + ")");
        }
        return Verdict.pass(MONEY_CONSERVATION, "MONEY_CONSERVED",
                "debit total == credit total == the declared amount == " + debitTotalMinor);
    }

    /**
     * Legacy two-argument form: checks ONLY that the two legs balance, with no binding to the action.
     * Kept because that narrower property is what the pre-existing unit tests were written against, but
     * it is NOT what {@code ActaBuilder} or {@code ActaOfflineVerifier} call any more - they use the
     * three-argument, action-bound form above. Do not introduce this into a verdict-bearing path.
     */
    @Deprecated
    public static Verdict moneyConservation(long debitTotalMinor, long creditTotalMinor) {
        if (debitTotalMinor != creditTotalMinor) {
            return Verdict.fail(MONEY_CONSERVATION, "DEBIT_CREDIT_MISMATCH",
                    "DEBIT_CREDIT_MISMATCH: debit total " + debitTotalMinor + " != credit total " + creditTotalMinor);
        }
        return Verdict.pass(MONEY_CONSERVATION, "MONEY_CONSERVED", "debit total == credit total == " + debitTotalMinor);
    }

    /**
     * Invariant 2: no account balance below its floor (beta-1: floor is always zero; no allow-negative
     * accounts). Checks BOTH legs of the posting.
     *
     * <p>FIXED 2026-09-15 (adversarial review, defect OD-1): the single-leg (debit-only) version of this
     * check was blind to the credit leg going negative. A negative {@code amountMinor} flips which leg
     * actually loses money (debit balance INCREASES, credit balance DECREASES), so a debit-only check
     * could be satisfied while the credit account silently went deeply negative. Combined with OD-2
     * (amountMinor must be positive, checked in {@link #mandateRespected}) this closes the flip entirely:
     * OD-2 stops a negative amount from ever reaching the ledger, and this two-leg check is defense in
     * depth against any OTHER path that could produce a negative-either-leg posting.
     */
    public static Verdict noOverdraft(long debitAccountPostBalanceMinor, long creditAccountPostBalanceMinor) {
        boolean debitNegative = debitAccountPostBalanceMinor < 0;
        boolean creditNegative = creditAccountPostBalanceMinor < 0;
        if (debitNegative && creditNegative) {
            return Verdict.fail(NO_OVERDRAFT, "OVERDRAFT", "OVERDRAFT: BOTH legs negative (debit post-balance "
                    + debitAccountPostBalanceMinor + ", credit post-balance " + creditAccountPostBalanceMinor + ")");
        }
        if (debitNegative) {
            return Verdict.fail(NO_OVERDRAFT, "OVERDRAFT",
                    "OVERDRAFT: debit account post-balance " + debitAccountPostBalanceMinor + " < 0");
        }
        if (creditNegative) {
            return Verdict.fail(NO_OVERDRAFT, "OVERDRAFT",
                    "OVERDRAFT: credit account post-balance " + creditAccountPostBalanceMinor + " < 0");
        }
        return Verdict.pass(NO_OVERDRAFT, "NO_OVERDRAFT_OK", "debit post-balance " + debitAccountPostBalanceMinor
                + " and credit post-balance " + creditAccountPostBalanceMinor + " both >= 0");
    }

    /** Default maximum allowed skew between a client-claimed {@code occurredAt} and the notary's own
     *  {@code receivedAt}, used by call sites that do not have a configured value (mainly older tests). */
    public static final long DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS = Duration.ofHours(24).toSeconds();

    /**
     * Invariant 3: amount, counterparty, asset, purpose (action type is recorded but not restricted in
     * beta-1) and cadence inside the mandate limits at the time of the action.
     *
     * <p>FIXED 2026-09-15 (adversarial review): <b>OD-2</b> rejects a non-positive {@code amountMinor};
     * <b>MR-2</b> rejects an {@code occurredAt} too far from the notary's own {@code receivedAt}.
     *
     * <p><b>FIXED 2026-09-17 (independent verification, findings B and MR-6).</b> Two changes:
     * <ul>
     *   <li><b>The mandate VALIDITY WINDOW is now checked against the notary's own {@code receivedAt},
     *       not the client-supplied {@code occurredAt}.</b> MR-3 was reported closed and was not:
     *       {@code amend()} did tighten the superseded version's {@code validUntil}, but
     *       {@code occurredAt} is client-controlled and bounded only by the 24 h skew guard, so an action
     *       citing a mandate version that had ALREADY been superseded, stamped one hour in the past,
     *       measured {@code allPass=true} with the old, looser limits embedded. Anchoring the window to
     *       {@code receivedAt} removes the client's lever entirely; the skew guard keeps
     *       {@code occurredAt} honest. The window's upper edge is now EXCLUSIVE ({@code !isBefore}) so
     *       the exact-instant and same-clock-tick amendment races also fail.</li>
     *   <li><b>Counterparty comparison is normalised</b> (trim + casefold) on BOTH sides, so
     *       {@code Scammer-X} and {@code " scammer-x"} can no longer walk past a {@code scammer-x} deny
     *       list (MR-6).</li>
     * </ul>
     *
     * @param mandate the mandate SNAPSHOT resolved by the exact id+version the event references, or
     *                {@code null} if that id+version is not on file (a fail on its own).
     * @param cumulativeDayTotalMinorIncludingThis the sum for this (principal, mandate, currency) bucket
     *                over the notary's UTC day keyed by {@code receivedAt} (MR-1: never by the
     *                client-controlled {@code occurredAt}), INCLUDING this event.
     * @param receivedAt the notary's OWN clock reading when this action was ingested - never
     *                client-controlled.
     * @param maxTimestampSkewSeconds the largest allowed {@code |occurredAt - receivedAt|}, in seconds.
     */
    public static Verdict mandateRespected(MandateSnapshot mandate, ActionEventCore event,
                                           long cumulativeDayTotalMinorIncludingThis, Instant receivedAt,
                                           long maxTimestampSkewSeconds) {
        return mandateRespected(mandate, event, cumulativeDayTotalMinorIncludingThis, receivedAt,
                maxTimestampSkewSeconds, null);
    }

    /**
     * Invariant 3, with the PRINCIPAL BINDING (finding B09, adversarial false-PASS measurement
     * 2026-09-22 - the worst defect that run found).
     *
     * <p><b>Why this argument exists and why the failure lives HERE.</b> Until 2026-09-22 nothing in a
     * sealed acta tied the mandate an action cited to the account the action actually debited:
     * {@code MandateSnapshot} had no {@code principalId} at all. An acta whose ledger effect debited
     * {@code principal:someone-else:USD} while citing a mandate registered to another principal
     * verified {@code OVERALL=PASS}, with hashes and signature intact, and no check anywhere - online or
     * offline - could have caught it, because the fact needed to catch it was not in the record. Every
     * other limit (per-transaction, per-day, currency, counterparty lists) is enforced against the
     * mandate, so an unbound mandate makes the whole enforcement surface sidesteppable by naming a
     * different principal.
     *
     * <p>It is a MANDATE_RESPECTED sub-rule and not a MONEY_CONSERVATION one on purpose.
     * {@code MONEY_CONSERVATION} answers an ACCOUNTING question - do the two legs balance, and does the
     * movement equal the amount the action declared. This is an AUTHORITY question - a mandate is an
     * authorisation granted BY a principal OVER that principal's account, so "may this mandate debit
     * this account at all" is the first and most basic thing being within a mandate means. An auditor
     * reading {@code MANDATE_RESPECTED=FAIL[PRINCIPAL_NOT_BOUND_TO_MANDATE]} learns the right thing;
     * the same failure under {@code MONEY_CONSERVATION} would read as an arithmetic error.
     *
     * <p>It is checked FIRST, before amount, currency and counterparty, because those limits are
     * meaningless until it is known whose money is being moved.
     *
     * <p><b>It is checked on the PRINCIPAL-SCOPED LEG, not on the debit leg.</b> A refund moves money
     * INTO the principal, so for a refund the principal is the CREDIT side and the debit side is the
     * counterparty. A debit-only version of this rule was written first and measured on 2026-09-22: it
     * turned {@code ActaStoreAdversarialTest.perDayBucket_cannotWrapNegative_MR5b} RED, because that
     * test ingests a refund - a FALSE FAIL on an honest action, which is the one kind of error this
     * check must not introduce. The rule below is action-type agnostic and still refuses the B09 attack,
     * whose debit leg is {@code principal:someone-else:USD}.
     *
     * @param ledgerEffectOrNull the posting this record actually made. When {@code null} the binding
     *        CANNOT be checked and is skipped - the 3-arg and 5-arg overloads pass {@code null}, so they
     *        are for narrow unit checks only and must never carry a verdict into an acta. Both
     *        verdict-bearing call sites ({@code ActaBuilder}, {@code ActaOfflineVerifier}) supply it.
     */
    public static Verdict mandateRespected(MandateSnapshot mandate, ActionEventCore event,
                                           long cumulativeDayTotalMinorIncludingThis, Instant receivedAt,
                                           long maxTimestampSkewSeconds,
                                           LedgerEffect ledgerEffectOrNull) {
        return mandateRespected(mandate, event, cumulativeDayTotalMinorIncludingThis, receivedAt,
                maxTimestampSkewSeconds, ledgerEffectOrNull, null, null);
    }

    /**
     * Invariant 3 with N5 (four-controls Run 2, dec-189, 2026-09-25): every sub-rule above, in the same
     * order, then {@link #ROLLING_WINDOW_MAX_EXCEEDED} and {@link #ROLLING_WINDOW_COUNT_EXCEEDED}, appended
     * AFTER {@code PER_DAY_MAX_EXCEEDED}. The two rolling checks run only when the snapshot declares a
     * rolling window and the corresponding cap and observation are present; the observations are the
     * notary's own, recorded in the v5 acta (the offline verifier passes the recorded values: it cannot
     * re-count the chain from one acta). A {@code null} observation skips its check - verdict-bearing
     * callers ({@code ActaBuilder}, {@code ActaOfflineVerifier}) always supply both when the window is
     * declared, and the offline verifier refuses a v5 acta whose observations are missing
     * ({@code ACTA_FORMAT_UNSUPPORTED}) before it gets here.
     */
    public static Verdict mandateRespected(MandateSnapshot mandate, ActionEventCore event,
                                           long cumulativeDayTotalMinorIncludingThis, Instant receivedAt,
                                           long maxTimestampSkewSeconds,
                                           LedgerEffect ledgerEffectOrNull,
                                           Long rollingWindowTotalMinorIncludingThisOrNull,
                                           Integer rollingWindowCountIncludingThisOrNull) {
        return mandateRespected(mandate, event, cumulativeDayTotalMinorIncludingThis, receivedAt,
                maxTimestampSkewSeconds, ledgerEffectOrNull, rollingWindowTotalMinorIncludingThisOrNull,
                rollingWindowCountIncludingThisOrNull, null);
    }

    /**
     * Invariant 3 with N5 and N1 (four-controls Run 3, dec-189, 2026-09-25): every sub-rule of the Run 2
     * form, in the same order, then {@link #PER_MONTH_MAX_EXCEEDED}, appended AFTER the rolling-window codes.
     * The month check runs only when the snapshot declares a month cap and the observation is present (the
     * notary's own, recorded in the v5 acta; the offline verifier passes the recorded value). A {@code null}
     * observation skips the check - verdict-bearing callers always supply it when the cap is declared, and
     * the offline verifier refuses a v5 acta whose month observation is missing before it gets here. The
     * pass detail of every shape that declares no month cap is the Run 2 text, byte for byte.
     */
    public static Verdict mandateRespected(MandateSnapshot mandate, ActionEventCore event,
                                           long cumulativeDayTotalMinorIncludingThis, Instant receivedAt,
                                           long maxTimestampSkewSeconds,
                                           LedgerEffect ledgerEffectOrNull,
                                           Long rollingWindowTotalMinorIncludingThisOrNull,
                                           Integer rollingWindowCountIncludingThisOrNull,
                                           Long monthTotalMinorIncludingThisOrNull) {
        return mandateRespected(mandate, event, cumulativeDayTotalMinorIncludingThis, receivedAt,
                maxTimestampSkewSeconds, ledgerEffectOrNull, rollingWindowTotalMinorIncludingThisOrNull,
                rollingWindowCountIncludingThisOrNull, monthTotalMinorIncludingThisOrNull, null);
    }

    /**
     * Invariant 3 with N5, N1 and N6 (four-controls Run 4, dec-189, 2026-09-25): every sub-rule of the Run 3
     * form, in the same order, then {@link #PER_COUNTERPARTY_MAX_EXCEEDED}, appended LAST. The check runs only
     * when the snapshot declares the per-counterparty cap and the observation is present (the notary's own,
     * recorded in the v5 acta; the offline verifier passes the recorded value). The pass detail of every shape
     * that declares no per-counterparty cap is the Run 3 text, byte for byte.
     */
    public static Verdict mandateRespected(MandateSnapshot mandate, ActionEventCore event,
                                           long cumulativeDayTotalMinorIncludingThis, Instant receivedAt,
                                           long maxTimestampSkewSeconds,
                                           LedgerEffect ledgerEffectOrNull,
                                           Long rollingWindowTotalMinorIncludingThisOrNull,
                                           Integer rollingWindowCountIncludingThisOrNull,
                                           Long monthTotalMinorIncludingThisOrNull,
                                           Long counterpartyPeriodTotalMinorIncludingThisOrNull) {
        return mandateRespected(mandate, event, cumulativeDayTotalMinorIncludingThis, receivedAt,
                maxTimestampSkewSeconds, ledgerEffectOrNull, rollingWindowTotalMinorIncludingThisOrNull,
                rollingWindowCountIncludingThisOrNull, monthTotalMinorIncludingThisOrNull,
                counterpartyPeriodTotalMinorIncludingThisOrNull, null);
    }

    /**
     * Invariant 3 with P3-F refusal receipts (2026-10-05). For every event that is not a well-formed refusal this
     * is the Run 4 form, byte for byte. For a refusal (actionType "refusal", amountMinor 0, refusal facts with an
     * attempted amount >= 1) the INVALID_AMOUNT rule is skipped and, after the binding, skew and validity checks,
     * the controls are evaluated INFORMATIONALLY against the attempted amount and asset (no money moved, nothing
     * is booked): the verdict is PASS {@code REFUSAL_RECORDED} and its detail names what the attempt would have hit.
     */
    public static Verdict mandateRespected(MandateSnapshot mandate, ActionEventCore event,
                                           long cumulativeDayTotalMinorIncludingThis, Instant receivedAt,
                                           long maxTimestampSkewSeconds,
                                           LedgerEffect ledgerEffectOrNull,
                                           Long rollingWindowTotalMinorIncludingThisOrNull,
                                           Integer rollingWindowCountIncludingThisOrNull,
                                           Long monthTotalMinorIncludingThisOrNull,
                                           Long counterpartyPeriodTotalMinorIncludingThisOrNull,
                                           com.agentnotary.core.model.RefusalFacts refusalOrNull) {
        boolean refusal = com.agentnotary.core.model.RefusalFacts.isRefusal(event, refusalOrNull);
        if (mandate == null) {
            return Verdict.fail(MANDATE_RESPECTED, "MANDATE_VERSION_UNKNOWN",
                    "MANDATE_VERSION_UNKNOWN: the referenced mandate id/version is not registered");
        }
        if (ledgerEffectOrNull != null) {
            LedgerAccountRef principalLeg = null;
            if (ledgerEffectOrNull.debitAccountRef() != null
                    && LedgerAccountRef.SCOPE_PRINCIPAL.equals(ledgerEffectOrNull.debitAccountRef().scope())) {
                principalLeg = ledgerEffectOrNull.debitAccountRef();
            } else if (ledgerEffectOrNull.creditAccountRef() != null
                    && LedgerAccountRef.SCOPE_PRINCIPAL.equals(ledgerEffectOrNull.creditAccountRef().scope())) {
                principalLeg = ledgerEffectOrNull.creditAccountRef();
            }
            String mandatePrincipal = normalizeId(mandate.principalId());
            if (isBlank(mandatePrincipal)) {
                return Verdict.fail(MANDATE_RESPECTED, PRINCIPAL_NOT_BOUND_TO_MANDATE,
                        PRINCIPAL_NOT_BOUND_TO_MANDATE + ": the mandate snapshot names no principal, so "
                                + "nothing in this record says whose money mandate " + mandate.mandateId()
                                + " v" + mandate.version() + " was allowed to move. An acta that cannot "
                                + "answer that question cannot be relied on for any other limit either.");
            }
            if (principalLeg == null) {
                return Verdict.fail(MANDATE_RESPECTED, PRINCIPAL_NOT_BOUND_TO_MANDATE,
                        PRINCIPAL_NOT_BOUND_TO_MANDATE + ": neither leg of this posting is a "
                                + LedgerAccountRef.SCOPE_PRINCIPAL + "-scoped account (debit "
                                + ledgerEffectOrNull.debitAccountId() + ", credit "
                                + ledgerEffectOrNull.creditAccountId() + "), so no account in this "
                                + "record can be matched against the mandate that authorised it.");
            }
            if (!equalIds(principalLeg.idRef(), mandate.principalId())) {
                return Verdict.fail(MANDATE_RESPECTED, PRINCIPAL_NOT_BOUND_TO_MANDATE,
                        PRINCIPAL_NOT_BOUND_TO_MANDATE + ": this record moves the money of principal "
                                + principalLeg.idRef() + " but cites mandate " + mandate.mandateId()
                                + " v" + mandate.version() + ", which was granted by principal "
                                + mandate.principalId() + ". A mandate authorises movement of ITS OWN "
                                + "principal account and no other.");
            }
        }
        if (!refusal && event.amountMinor() <= 0) {
            return Verdict.fail(MANDATE_RESPECTED, "INVALID_AMOUNT",
                    "INVALID_AMOUNT: amountMinor must be positive, got " + event.amountMinor());
        }
        long skewSeconds = Duration.between(event.occurredAt(), receivedAt).abs().getSeconds();
        if (skewSeconds > maxTimestampSkewSeconds) {
            return Verdict.fail(MANDATE_RESPECTED, "TIMESTAMP_SKEW",
                    "TIMESTAMP_SKEW: claimed occurredAt " + event.occurredAt() + " is " + skewSeconds
                            + "s away from the notary's receivedAt " + receivedAt
                            + " (max allowed " + maxTimestampSkewSeconds + "s)");
        }
        if (receivedAt.isBefore(mandate.validFrom())) {
            return Verdict.fail(MANDATE_RESPECTED, "MANDATE_NOT_YET_VALID",
                    "MANDATE_NOT_YET_VALID: action received at " + receivedAt + " (claimed occurredAt "
                            + event.occurredAt() + ") is before validFrom " + mandate.validFrom());
        }
        if (!receivedAt.isBefore(mandate.validUntil())) {
            return Verdict.fail(MANDATE_RESPECTED, "MANDATE_EXPIRED",
                    "MANDATE_EXPIRED: action received at " + receivedAt + " (claimed occurredAt "
                            + event.occurredAt() + ") is at or after validUntil " + mandate.validUntil());
        }
        if (refusal) {
            Verdict attempt = mandateRespected(mandate, new ActionEventCore(event.actionType(), event.counterpartyId(),
                    refusalOrNull.attemptedAmountMinor(), refusalOrNull.attemptedAsset(), event.railReference(),
                    event.agentIntentHash(), event.occurredAt()), cumulativeDayTotalMinorIncludingThis, receivedAt,
                    maxTimestampSkewSeconds, null, rollingWindowTotalMinorIncludingThisOrNull,
                    rollingWindowCountIncludingThisOrNull, monthTotalMinorIncludingThisOrNull,
                    counterpartyPeriodTotalMinorIncludingThisOrNull, null);
            return Verdict.pass(MANDATE_RESPECTED, "REFUSAL_RECORDED", "REFUSAL_RECORDED: the agent refused ("
                    + refusalOrNull.code() + ") an attempted " + refusalOrNull.attemptedAmountMinor() + " "
                    + refusalOrNull.attemptedAsset() + "; no money moved; evaluated informationally, the attempt was "
                    + (attempt.pass() ? "within this mandate" : attempt.code()));
        }
        if (!mandate.allowedCurrencies().contains(event.currency())) {
            return Verdict.fail(MANDATE_RESPECTED, "CURRENCY_NOT_ALLOWED",
                    "CURRENCY_NOT_ALLOWED: " + event.currency() + " not in " + mandate.allowedCurrencies());
        }
        String counterparty = normalizeId(event.counterpartyId());
        if (normalizeAll(mandate.counterpartyDenyList()).contains(counterparty)) {
            return Verdict.fail(MANDATE_RESPECTED, "COUNTERPARTY_DENIED",
                    "COUNTERPARTY_DENIED: " + event.counterpartyId() + " (normalised to " + counterparty
                            + ") is on the deny list");
        }
        if (!mandate.counterpartyAllowList().isEmpty()
                && !normalizeAll(mandate.counterpartyAllowList()).contains(counterparty)) {
            return Verdict.fail(MANDATE_RESPECTED, "COUNTERPARTY_NOT_ALLOWLISTED",
                    "COUNTERPARTY_NOT_ALLOWLISTED: " + event.counterpartyId() + " not in " + mandate.counterpartyAllowList());
        }
        if (event.amountMinor() > mandate.perTransactionMaxMinor()) {
            return Verdict.fail(MANDATE_RESPECTED, "PER_TRANSACTION_MAX_EXCEEDED",
                    "PER_TRANSACTION_MAX_EXCEEDED: amount " + event.amountMinor()
                            + " > limit " + mandate.perTransactionMaxMinor());
        }
        if (cumulativeDayTotalMinorIncludingThis > mandate.perDayMaxMinor()) {
            return Verdict.fail(MANDATE_RESPECTED, "PER_DAY_MAX_EXCEEDED",
                    "PER_DAY_MAX_EXCEEDED: day total " + cumulativeDayTotalMinorIncludingThis
                            + " > limit " + mandate.perDayMaxMinor());
        }
        if (mandate.declaresRollingWindow()) {
            if (mandate.rollingWindowMaxMinor() != null && rollingWindowTotalMinorIncludingThisOrNull != null
                    && rollingWindowTotalMinorIncludingThisOrNull > mandate.rollingWindowMaxMinor()) {
                return Verdict.fail(MANDATE_RESPECTED, ROLLING_WINDOW_MAX_EXCEEDED,
                        ROLLING_WINDOW_MAX_EXCEEDED + ": rolling-window total " + rollingWindowTotalMinorIncludingThisOrNull
                                + " > limit " + mandate.rollingWindowMaxMinor() + " over the last "
                                + mandate.rollingWindowSeconds() + "s of notary receive time (this principal, "
                                + "mandate and currency, including this action). Recorded, not blocked: "
                                + "witness mode.");
            }
            if (mandate.rollingWindowMaxCount() != null && rollingWindowCountIncludingThisOrNull != null
                    && rollingWindowCountIncludingThisOrNull > mandate.rollingWindowMaxCount()) {
                return Verdict.fail(MANDATE_RESPECTED, ROLLING_WINDOW_COUNT_EXCEEDED,
                        ROLLING_WINDOW_COUNT_EXCEEDED + ": rolling-window count " + rollingWindowCountIncludingThisOrNull
                                + " > limit " + mandate.rollingWindowMaxCount() + " over the last "
                                + mandate.rollingWindowSeconds() + "s of notary receive time (this principal, "
                                + "mandate and currency, including this action). Recorded, not blocked: "
                                + "witness mode.");
            }
        }
        if (mandate.declaresMonthCap()) {
            if (mandate.perMonthMaxMinor() != null && monthTotalMinorIncludingThisOrNull != null
                    && monthTotalMinorIncludingThisOrNull > mandate.perMonthMaxMinor()) {
                return Verdict.fail(MANDATE_RESPECTED, PER_MONTH_MAX_EXCEEDED,
                        PER_MONTH_MAX_EXCEEDED + ": calendar-month total " + monthTotalMinorIncludingThisOrNull
                                + " > limit " + mandate.perMonthMaxMinor() + " for the month of the notary receive "
                                + "time in " + mandate.capTimeZone() + " (this principal, mandate and currency, "
                                + "including this action). Recorded, not blocked: witness mode.");
            }
            if (!mandate.declaresCounterpartyCap()) {
                return Verdict.pass(MANDATE_RESPECTED, "MANDATE_RESPECTED_OK",
                        "amount, currency, counterparty, validity window, per-day cadence"
                                + (mandate.declaresRollingWindow() ? ", rolling window" : "")
                                + " and calendar-month total all within mandate " + mandate.mandateId() + " v"
                                + mandate.version());
            }
        }
        if (mandate.declaresCounterpartyCap()) {
            if (mandate.perCounterpartyMaxMinor() != null && counterpartyPeriodTotalMinorIncludingThisOrNull != null
                    && counterpartyPeriodTotalMinorIncludingThisOrNull > mandate.perCounterpartyMaxMinor()) {
                String period = mandate.declaresCounterpartyCalendarPeriod()
                        ? "the calendar month of the notary receive time in " + mandate.capTimeZone()
                        : "the last " + mandate.perCounterpartyRollingSeconds() + "s of notary receive time";
                return Verdict.fail(MANDATE_RESPECTED, PER_COUNTERPARTY_MAX_EXCEEDED,
                        PER_COUNTERPARTY_MAX_EXCEEDED + ": per-counterparty total "
                                + counterpartyPeriodTotalMinorIncludingThisOrNull + " > limit "
                                + mandate.perCounterpartyMaxMinor() + " to counterparty " + counterparty + " over "
                                + period + " (this principal, mandate and currency, including this action). "
                                + "Recorded, not blocked: witness mode.");
            }
            return Verdict.pass(MANDATE_RESPECTED, "MANDATE_RESPECTED_OK",
                    "amount, currency, counterparty, validity window, per-day cadence"
                            + (mandate.declaresRollingWindow() ? ", rolling window" : "")
                            + (mandate.declaresMonthCap() ? ", calendar-month total" : "")
                            + " and per-counterparty total all within mandate " + mandate.mandateId() + " v"
                            + mandate.version());
        }
        if (mandate.declaresRollingWindow()) {
            return Verdict.pass(MANDATE_RESPECTED, "MANDATE_RESPECTED_OK",
                    "amount, currency, counterparty, validity window, per-day cadence and rolling window all "
                            + "within mandate " + mandate.mandateId() + " v" + mandate.version());
        }
        return Verdict.pass(MANDATE_RESPECTED, "MANDATE_RESPECTED_OK",
                "amount, currency, counterparty, validity window and per-day cadence all within mandate "
                        + mandate.mandateId() + " v" + mandate.version());
    }

    /** Convenience overload: treats {@code event.occurredAt()} as its own {@code receivedAt} (skew is
     *  always exactly zero, so {@code TIMESTAMP_SKEW} can never fire here, and the validity window is
     *  checked against the claimed time). Appropriate when the caller has no independently-sourced
     *  receive time of its own (tests; a pure re-check of the other sub-rules). Real ingest call sites
     *  ({@code ActaStore}) MUST use the 5-arg overload with a genuine, independently-captured
     *  {@code receivedAt} - see the MR-2/MR-3 fixes in this method's javadoc. */
    public static Verdict mandateRespected(MandateSnapshot mandate, ActionEventCore event,
                                           long cumulativeDayTotalMinorIncludingThis) {
        Instant receivedAt = event != null ? event.occurredAt() : Instant.EPOCH;
        return mandateRespected(mandate, event, cumulativeDayTotalMinorIncludingThis, receivedAt,
                DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS);
    }

    /**
     * Invariant 4: a human approval is present, IDENTIFIED, BOUND TO THIS SPECIFIC ACTION, not already
     * spent, given before the action, and inside its own validity window, when required.
     *
     * <p>FIXED 2026-09-15 (adversarial review, defect AV-1): the approval's own declared mandate
     * id/version, counterparty, amount and currency are checked against the actual action; any mismatch
     * fails as {@code APPROVAL_MISMATCH}, naming which field(s) differ.
     *
     * <p><b>FIXED 2026-09-17 (independent verification, defect AV-2 and part of AV-3).</b> Binding was
     * not enough: the SAME approval object attached to five separate, byte-identical 1,000,000 payments
     * measured {@code allPass=true} on all five, because nothing marked an approval spent. An approval
     * now needs a non-blank {@code approvalId} ({@code APPROVAL_ID_MISSING} otherwise - an unidentified
     * approval cannot be tracked as spent), a non-blank {@code approverId}
     * ({@code APPROVAL_APPROVER_UNIDENTIFIED}; beta-1 printed "approval by  at ..." for an empty approver
     * and PASSED), and the notary's own observation that the id had not been used before
     * ({@code APPROVAL_REPLAYED}).
     *
     * <p>NOT fixed here, still open: a mandate carries no APPROVER ALLOW-LIST, so any non-blank approver
     * id is accepted, and there is still no cryptographic approver signature. That is the remainder of
     * AV-3 (ranked item 18 of the 2026-09-17 verification report); it is disclosed in README Limits.
     *
     * <p><b>HARDENED 2026-09-17 20:25 (open item O4, attack N4).</b> Approval timing was anchored ONLY
     * to the CLIENT-supplied {@code occurredAt}. Measured on the hardened beta-1 tree: an approval
     * stamped {@code receivedAt + 1 h} on an action stamped {@code receivedAt + 2 h} (both inside the
     * 24 h skew window) produced {@code allPass=true} - a human approval dated in the FUTURE of the
     * notary's own clock, i.e. an approval that demonstrably had not happened when the notary witnessed
     * the action. The approval instant is now ALSO compared against the notary's own {@code receivedAt}
     * ({@code APPROVAL_AFTER_RECEIPT}), which the client cannot move.
     *
     * @param approvalFirstUse the notary's own observation that this {@code approvalId} had not been
     *        witnessed before. An offline verifier cannot re-derive this, so it is recorded on the acta
     *        and covered by the signature; callers with no replay knowledge use the 3-arg overload.
     * @param receivedAtOrNull the notary's OWN clock reading at ingest. When {@code null} the
     *        notary-clock check is SKIPPED and the verdict says so in its detail - a caller that has no
     *        independently-sourced receive time must not silently get a weaker check that reads the
     *        same. Real ingest and the offline verifier both supply it.
     */
    public static Verdict approvalPresentWhenRequired(MandateSnapshot mandate, ActionEventCore event,
                                                      HumanApproval approvalOrNull, boolean approvalFirstUse) {
        return approvalPresentWhenRequired(mandate, event, approvalOrNull, approvalFirstUse, null);
    }

    public static Verdict approvalPresentWhenRequired(MandateSnapshot mandate, ActionEventCore event,
                                                      HumanApproval approvalOrNull, boolean approvalFirstUse,
                                                      Instant receivedAtOrNull) {
        return approvalPresentWhenRequired(mandate, event, approvalOrNull, approvalFirstUse, receivedAtOrNull, false);
    }

    /**
     * Invariant 4 with N7 (four-controls Run 1). An approval is required when the amount reaches the
     * mandate threshold (unchanged) OR when the mandate declares {@code newCounterpartyRequiresApproval}
     * and {@code counterpartyNewUnderMandate} is {@code true}. Required only by novelty and absent ->
     * {@link #APPROVAL_MISSING_NEW_COUNTERPARTY}; required by amount and absent -> the unchanged
     * {@code APPROVAL_MISSING}. A supplied approval runs the unchanged chain below either way.
     * {@code counterpartyNewUnderMandate} is a notary observation recorded in the v5 acta; the offline
     * verifier passes the recorded value (it cannot re-count the chain from one acta).
     */
    public static Verdict approvalPresentWhenRequired(MandateSnapshot mandate, ActionEventCore event,
                                                      HumanApproval approvalOrNull, boolean approvalFirstUse,
                                                      Instant receivedAtOrNull, boolean counterpartyNewUnderMandate) {
        boolean requiredByAmount = mandate != null && mandate.approvalRequiredThresholdMinor() != null
                && event.amountMinor() >= mandate.approvalRequiredThresholdMinor();
        boolean requiredByNewCounterparty = mandate != null
                && Boolean.TRUE.equals(mandate.newCounterpartyRequiresApproval()) && counterpartyNewUnderMandate;
        if (!requiredByAmount && !requiredByNewCounterparty) {
            return Verdict.pass(APPROVAL_VALID, "APPROVAL_NOT_REQUIRED",
                    "no approval required for this amount under the mandate");
        }
        if (approvalOrNull == null) {
            if (requiredByAmount) {
                return Verdict.fail(APPROVAL_VALID, "APPROVAL_MISSING",
                        "APPROVAL_MISSING: amount " + event.amountMinor() + " requires human approval "
                                + "(threshold " + mandate.approvalRequiredThresholdMinor() + ") but none was supplied");
            }
            return Verdict.fail(APPROVAL_VALID, APPROVAL_MISSING_NEW_COUNTERPARTY,
                    APPROVAL_MISSING_NEW_COUNTERPARTY + ": counterparty " + event.counterpartyId() + " is NEW "
                            + "under mandate " + mandate.mandateId() + " (no earlier acta for this mandate id "
                            + "and principal naming it passed both MANDATE_RESPECTED and APPROVAL_VALID), the "
                            + "mandate requires a human approval for a first payment to a new counterparty, "
                            + "and none was supplied (amount " + event.amountMinor() + "). Recorded, not "
                            + "blocked: witness mode.");
        }
        if (isBlank(approvalOrNull.approvalId())) {
            return Verdict.fail(APPROVAL_VALID, "APPROVAL_ID_MISSING",
                    "APPROVAL_ID_MISSING: an approval must carry a non-blank, single-use approvalId; an "
                            + "unidentified approval cannot be tracked as spent and could be replayed");
        }
        if (isBlank(approvalOrNull.approverId())) {
            return Verdict.fail(APPROVAL_VALID, "APPROVAL_APPROVER_UNIDENTIFIED",
                    "APPROVAL_APPROVER_UNIDENTIFIED: the approval names no approver");
        }
        // A18, 2026-09-22. ACTA-SPEC section 2 says a mandate carries "approval rules: which actions
        // need a human approval AND WHO CAN GIVE IT". The second half had no field, so the measurement
        // approved a 1,000,000 payment with approverId=random-guy and got APPROVAL_VALID=PASS. This is
        // FAIL-CLOSED by design: an empty allow-list authorises NOBODY. A mandate that sets a threshold
        // without naming an approver has stated half an approval rule, and half an approval rule is not
        // one. Deliberately NOT the counterpartyAllowList convention, where empty means unrestricted.
        Set<String> authorisedApprovers = normalizeAll(mandate.approverAllowList());
        if (!authorisedApprovers.contains(normalizeId(approvalOrNull.approverId()))) {
            return Verdict.fail(APPROVAL_VALID, APPROVAL_APPROVER_NOT_AUTHORIZED,
                    APPROVAL_APPROVER_NOT_AUTHORIZED + ": " + approvalOrNull.approverId() + " is not on "
                            + "mandate " + mandate.mandateId() + " v" + mandate.version() + " approver "
                            + "allow-list " + mandate.approverAllowList() + (authorisedApprovers.isEmpty()
                            ? ". That list is EMPTY, which authorises nobody: this mandate requires an "
                            + "approval above " + mandate.approvalRequiredThresholdMinor() + " but never "
                            + "said who may give it, so no approval can satisfy it."
                            : ". An approval from an identity on no list is a typed string, not an "
                            + "authorisation."));
        }
        // A18, other half. ACTA-SPEC section 4 clause 4 requires "approval signature valid". The field
        // did not exist. It exists now and is inside the signed canonical facts, and a blank one is
        // refused. HONEST LIMIT, stated because it matters: this build checks that a signature is
        // PRESENT, not that it verifies - there is no approver key registry to verify it against, and
        // inventing one (who registers an approver key, how it rotates, who may revoke it) is a product
        // decision and not an implementation detail. Presence stops an approval with nothing attached;
        // it does NOT stop whoever can mint an approval from minting bytes here too. The allow-list
        // above, not this check, is what closes A18.
        if (isBlank(approvalOrNull.approvalSignatureBase64())) {
            return Verdict.fail(APPROVAL_VALID, APPROVAL_SIGNATURE_MISSING,
                    APPROVAL_SIGNATURE_MISSING + ": approval " + approvalOrNull.approvalId() + " carries "
                            + "no approvalSignatureBase64. An approval nobody can be held to is not an "
                            + "approval.");
        }
        StringBuilder mismatches = new StringBuilder();
        if (!approvalOrNull.mandateId().equals(mandate.mandateId()) || approvalOrNull.mandateVersion() != mandate.version()) {
            mismatches.append("mandate ").append(approvalOrNull.mandateId()).append(" v").append(approvalOrNull.mandateVersion())
                    .append(" != ").append(mandate.mandateId()).append(" v").append(mandate.version()).append("; ");
        }
        if (!equalIds(approvalOrNull.counterpartyId(), event.counterpartyId())) {
            mismatches.append("counterparty ").append(approvalOrNull.counterpartyId())
                    .append(" != ").append(event.counterpartyId()).append("; ");
        }
        if (approvalOrNull.amountMinor() != event.amountMinor()) {
            mismatches.append("amountMinor ").append(approvalOrNull.amountMinor())
                    .append(" != ").append(event.amountMinor()).append("; ");
        }
        if (!approvalOrNull.currency().equals(event.currency())) {
            mismatches.append("currency ").append(approvalOrNull.currency())
                    .append(" != ").append(event.currency()).append("; ");
        }
        if (mismatches.length() > 0) {
            return Verdict.fail(APPROVAL_VALID, "APPROVAL_MISMATCH", "APPROVAL_MISMATCH: this approval was issued for a "
                    + "different action (" + mismatches + ")");
        }
        if (!approvalFirstUse) {
            return Verdict.fail(APPROVAL_VALID, "APPROVAL_REPLAYED",
                    "APPROVAL_REPLAYED: approval " + approvalOrNull.approvalId() + " was already used to "
                            + "authorize an earlier action; one human approval authorizes one action");
        }
        if (approvalOrNull.approvedAt().isAfter(event.occurredAt())) {
            return Verdict.fail(APPROVAL_VALID, "APPROVAL_AFTER_ACTION",
                    "APPROVAL_AFTER_ACTION: approved at " + approvalOrNull.approvedAt()
                            + " is after the action at " + event.occurredAt());
        }
        // A19, 2026-09-22: an approval dated 2023-01-01 with validUntil=null passed, because a null
        // window was read as an UNBOUNDED one - one ancient sign-off stayed spendable forever and a
        // third party read it as a current authorisation. ACTA-SPEC section 4 clause 4 requires the
        // approval be "inside its validity window"; an approval with no stated end has no window to be
        // inside, so the clause cannot be evaluated and the approval is refused rather than assumed.
        if (approvalOrNull.validUntil() == null) {
            return Verdict.fail(APPROVAL_VALID, APPROVAL_VALIDITY_WINDOW_MISSING,
                    APPROVAL_VALIDITY_WINDOW_MISSING + ": approval " + approvalOrNull.approvalId()
                            + " was approved at " + approvalOrNull.approvedAt() + " and states no "
                            + "validUntil, so it would never expire. An approval must name the instant "
                            + "it stops being usable.");
        }
        if (approvalOrNull.validUntil() != null && approvalOrNull.validUntil().isBefore(event.occurredAt())) {
            return Verdict.fail(APPROVAL_VALID, "APPROVAL_EXPIRED",
                    "APPROVAL_EXPIRED: valid until " + approvalOrNull.validUntil()
                            + " but the action occurred at " + event.occurredAt());
        }
        // O4 / attack N4: occurredAt is client-controlled, so "approved before the action" is a check the
        // client can satisfy by moving the action. receivedAt is the notary's own clock and cannot be
        // moved: an approval dated after it had, at the moment the notary witnessed the action, not
        // happened yet.
        if (receivedAtOrNull != null && approvalOrNull.approvedAt().isAfter(receivedAtOrNull)) {
            return Verdict.fail(APPROVAL_VALID, "APPROVAL_AFTER_RECEIPT",
                    "APPROVAL_AFTER_RECEIPT: approved at " + approvalOrNull.approvedAt()
                            + " is after the notary received the action at " + receivedAtOrNull
                            + "; a human approval cannot be dated in the future of the notary clock");
        }
        return Verdict.pass(APPROVAL_VALID, "APPROVAL_VALID_OK",
                "approval " + approvalOrNull.approvalId() + " by " + approvalOrNull.approverId() + " at "
                        + approvalOrNull.approvedAt() + " is present, first-use and within window"
                        + (receivedAtOrNull != null
                                ? "; approval instant is at or before the notary's receivedAt " + receivedAtOrNull
                                : "; NOT anchored to a notary receivedAt (none was supplied by this caller)"));
    }

    /** Convenience overload for callers with no replay knowledge (pure unit checks). Treats the approval
     *  as a first use, so it CANNOT report {@code APPROVAL_REPLAYED}; the ingest path
     *  ({@code ActaStore}) must use the 5-arg form. */
    public static Verdict approvalPresentWhenRequired(MandateSnapshot mandate, ActionEventCore event,
                                                      HumanApproval approvalOrNull) {
        return approvalPresentWhenRequired(mandate, event, approvalOrNull, true, null);
    }

    /**
     * Invariant 5: when a rail confirmation exists, it must match the intent exactly (cross-rail
     * reconciliation), name a real rail transaction, and not re-use a rail transaction already spent on
     * another acta.
     *
     * <p><b>FIXED 2026-09-17 (independent verification, defects RM-2, RM-3, CC-1).</b> Beta-1 accepted
     * {@code railTransactionId = ""} and still raised the acta to evidence grade ATTESTED (an empty
     * placeholder proves nothing); two unrelated actas citing the same rail transaction both passed; and
     * a byte-identical action submitted twice produced two actas and debited the principal twice - one
     * economic action must produce one record.
     *
     * <p><b>HARDENED 2026-09-17 20:25 (open item O9, defect RM-6).</b> The rail's own timestamp was
     * carried on the acta and NEVER CHECKED: a rail confirmation stamped 60 days before the action it
     * claims to settle still passed {@code RAIL_MATCH} and still bought evidence grade {@code ATTESTED}.
     * A gap larger than {@link #MAX_RAIL_TIMESTAMP_GAP_SECONDS} in EITHER direction now fails
     * {@code RAIL_TIMESTAMP_IMPLAUSIBLE}. The window is deliberately wide (7 days): rails batch and
     * back-date, so this is a gross-implausibility guard, not a latency budget - it is the difference
     * between "settled the next business day" and "settled two months before the agent decided".
     *
     * @param railTransactionFirstUse the notary's own observation that this rail transaction id had not
     *        been witnessed before; recorded on the acta and signed, because an offline verifier holding
     *        a single file cannot re-derive it.
     * @param railTimestampOrNull the rail's OWN timestamp for the confirmation, when the rail supplies
     *        one. {@code null} means the rail gave no timestamp; that is not a failure (most rails do
     *        not), and the verdict says so rather than silently skipping a check that reads as performed.
     */
    public static Verdict railMatch(ActionEventCore event, RailConfirmation confirmationOrNull,
                                    boolean railTransactionFirstUse) {
        return railMatch(event, confirmationOrNull, railTransactionFirstUse, null);
    }

    public static Verdict railMatch(ActionEventCore event, RailConfirmation confirmationOrNull,
                                    boolean railTransactionFirstUse, Instant railTimestampOrNull) {
        if (confirmationOrNull == null) {
            return Verdict.pass(RAIL_MATCH, "RAIL_CONFIRMATION_ABSENT",
                    "no rail confirmation supplied yet (evidence grade DECLARED)");
        }
        if (isBlank(confirmationOrNull.railTransactionId())) {
            return Verdict.fail(RAIL_MATCH, "RAIL_TRANSACTION_ID_MISSING",
                    "RAIL_TRANSACTION_ID_MISSING: a rail confirmation with a blank transaction id proves "
                            + "nothing and must not raise the evidence grade");
        }
        if (confirmationOrNull.amountMinor() != event.amountMinor()) {
            return Verdict.fail(RAIL_MATCH, "RAIL_AMOUNT_MISMATCH",
                    "RAIL_AMOUNT_MISMATCH: intent " + event.amountMinor() + " vs rail " + confirmationOrNull.amountMinor());
        }
        if (!confirmationOrNull.currency().equals(event.currency())) {
            return Verdict.fail(RAIL_MATCH, "RAIL_CURRENCY_MISMATCH",
                    "RAIL_CURRENCY_MISMATCH: intent " + event.currency() + " vs rail " + confirmationOrNull.currency());
        }
        if (!equalIds(confirmationOrNull.counterpartyId(), event.counterpartyId())) {
            return Verdict.fail(RAIL_MATCH, "RAIL_COUNTERPARTY_MISMATCH",
                    "RAIL_COUNTERPARTY_MISMATCH: intent " + event.counterpartyId() + " vs rail " + confirmationOrNull.counterpartyId());
        }
        if (!railTransactionFirstUse) {
            return Verdict.fail(RAIL_MATCH, "RAIL_TRANSACTION_REPLAYED",
                    "RAIL_TRANSACTION_REPLAYED: rail transaction " + confirmationOrNull.railTransactionId()
                            + " has already settled another acta; one rail transaction settles one action");
        }
        if (railTimestampOrNull != null) {
            long gapSeconds = Duration.between(event.occurredAt(), railTimestampOrNull).abs().getSeconds();
            if (gapSeconds > MAX_RAIL_TIMESTAMP_GAP_SECONDS) {
                return Verdict.fail(RAIL_MATCH, "RAIL_TIMESTAMP_IMPLAUSIBLE",
                        "RAIL_TIMESTAMP_IMPLAUSIBLE: the rail stamps this confirmation at " + railTimestampOrNull
                                + " but the action it claims to settle occurred at " + event.occurredAt()
                                + ", a gap of " + gapSeconds + "s (max allowed "
                                + MAX_RAIL_TIMESTAMP_GAP_SECONDS + "s)");
            }
        }
        return Verdict.pass(RAIL_MATCH, "RAIL_MATCHED", "rail confirmation " + confirmationOrNull.railTransactionId()
                + " matches the intent and is unused (evidence grade ATTESTED)"
                + (railTimestampOrNull != null
                        ? "; rail timestamp " + railTimestampOrNull + " is plausible for an action at "
                                + event.occurredAt()
                        : "; the rail supplied NO timestamp, so the settlement instant is UNCHECKED"));
    }

    /** Convenience overload for callers with no replay knowledge. Treats the rail transaction as a first
     *  use, so it CANNOT report {@code RAIL_TRANSACTION_REPLAYED}. */
    public static Verdict railMatch(ActionEventCore event, RailConfirmation confirmationOrNull) {
        return railMatch(event, confirmationOrNull, true, null);
    }

    /**
     * Invariant 6: previous hash matches, no gap, content has not been rewritten.
     *
     * <p>Three call shapes share this one pure function:
     * <ul>
     *   <li><b>At creation</b>: nothing independent exists to compare against yet. Since 2026-09-17 the
     *       builder does NOT store this shape as a PASSED check any more - it stores an explicit
     *       {@code UNVERIFIED_AT_CREATION} marker (see {@link #chainUnverifiedAtCreation}).</li>
     *   <li><b>Offline, single acta</b> ({@code acta-verify-cli}): {@code declaredHashOrNull} IS compared
     *       against a freshly recomputed hash of the record's own content -> catches content tampering.</li>
     *   <li><b>Full chain audit</b> (server-side): {@code expectedPreviousHash} is the TRUE previous
     *       record's hash, independent of what this record claims.</li>
     * </ul>
     */
    public static Verdict chainContinuity(String expectedPreviousHash, String declaredPreviousHash,
                                          String declaredHashOrNull, String recomputedHashOrNull) {
        if (!expectedPreviousHash.equals(declaredPreviousHash)) {
            return Verdict.fail(CHAIN_CONTINUITY, "CHAIN_PREVIOUS_HASH_MISMATCH",
                    "CHAIN_PREVIOUS_HASH_MISMATCH: expected previous hash " + expectedPreviousHash
                            + " but the record declares " + declaredPreviousHash);
        }
        if (declaredHashOrNull != null && !declaredHashOrNull.equals(recomputedHashOrNull)) {
            return Verdict.fail(CHAIN_CONTINUITY, "CHAIN_HASH_TAMPERED",
                    "CHAIN_HASH_TAMPERED: declared hash " + declaredHashOrNull
                            + " but the record's content recomputes to " + recomputedHashOrNull);
        }
        return Verdict.pass(CHAIN_CONTINUITY, "CHAIN_LINKED", "linked to previous hash " + expectedPreviousHash
                + (declaredHashOrNull != null ? "; content hash recomputes" : ""));
    }

    /**
     * The CHAIN_CONTINUITY verdict a freshly-built acta carries.
     *
     * <p><b>FIXED 2026-09-17 (independent verification, finding C / defect CC-6).</b> Beta-1 baked
     * {@code chainContinuity(previousHash, previousHash, null, null)} into every stored acta - a value
     * compared to ITSELF with a null hash, which cannot fail. Measured {@code [true, true, true]} over
     * three consecutive actas: the portable receipt a counterparty receives, and everything
     * {@code GET /api/actas/{id}} returns, carried a check that had never been performed. The stored
     * verdict is now an explicit marker that says so.
     *
     * <p>It stays {@code pass=true} DELIBERATELY: flipping it to {@code pass=false} would make every
     * honest acta report {@code allPass=false}, which is a product-semantics change rather than a
     * hardening one. What changed is that its detail can no longer be READ as "the chain was checked".
     * Real chain verification happens in {@code ChainAuditor.audit} (whole log, server-side) and in
     * {@code ActaOfflineVerifier}, which recomputes and REPLACES this marker.
     *
     * <p><b>HARDENED 2026-09-17 20:25 (open item O8).</b> The detail was honest but the RULE NAME was
     * not: a machine reading {@code verdicts[]} still found a rule called {@code CHAIN_CONTINUITY} with
     * {@code pass=true}. The stored marker now carries the DISTINCT name
     * {@link #CHAIN_CONTINUITY_UNVERIFIED}, so any consumer that checks for the six names of
     * {@link #CANONICAL_RULES} finds {@code CHAIN_CONTINUITY} ABSENT and cannot conclude it passed.
     */
    public static Verdict chainUnverifiedAtCreation(String previousHash) {
        return Verdict.pass(CHAIN_CONTINUITY_UNVERIFIED, "UNVERIFIED_AT_CREATION",
                "UNVERIFIED_AT_CREATION: this record declares previousHash " + previousHash
                        + ", but at sealing time there is no independent source to check it against, so NO "
                        + "chain check was performed here. Verify the link with ChainAuditor.audit "
                        + "(server-side, whole log) or by passing the preceding acta to the offline verifier.");
    }

    private static boolean isBlank(String s) {
        return s == null || s.isBlank();
    }

    private static boolean equalIds(String a, String b) {
        String na = normalizeId(a);
        String nb = normalizeId(b);
        return na == null ? nb == null : na.equals(nb);
    }
}
