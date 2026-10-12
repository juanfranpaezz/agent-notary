package com.agentnotary.app.acta;

import com.agentnotary.app.ingest.ActionEventRequest;
import com.agentnotary.app.ingest.IdentifierPrivacyGuard;
import com.agentnotary.app.ingest.IngestRefusedException;
import com.agentnotary.app.keys.NotaryKeyManager;
import com.agentnotary.core.acta.ActaBuilder;
import com.agentnotary.core.acta.ActaCanonical;
import com.agentnotary.core.acta.ActaRecord;
import com.agentnotary.core.chain.ChainAuditor;
import com.agentnotary.core.ledger.LedgerAccountRef;
import com.agentnotary.core.ledger.LedgerBook;
import com.agentnotary.core.ledger.LedgerEffect;
import com.agentnotary.core.mandate.MandateRegistry;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.HumanApproval;
import com.agentnotary.core.model.Mandate;
import com.agentnotary.core.model.RailConfirmation;
import com.agentnotary.core.sign.NotarySigner;
import com.agentnotary.core.verifier.InvariantVerifier;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

/**
 * Orchestrates one ingest: resolves the mandate, posts the witnessed movement to the ledger, builds
 * and signs the acta, and appends it to the chain. Beta-1: single JVM, in-memory, single writer (the
 * whole {@link #ingest} method is {@code synchronized}) - see README "Limits" for what Phase 1 changes.
 *
 * <p>Witness-mode design choice (ACTA-SPEC-v0.md section 6): {@code ingest} NEVER refuses an action
 * because a rule would fail. The ledger records what happened; the acta's verdicts say whether it was
 * allowed to happen. Blocking BEFORE the rail acts is gate mode (Phase 3), out of scope for beta-1.
 * A replayed approval or a duplicate rail transaction is therefore REFUSED THE SAME WAY every other
 * violation is: the acta is emitted and FAILS, naming the rule - not by throwing.
 *
 * <p>FIXED 2026-09-15 (adversarial review): <b>MR-1</b> the cadence bucket is keyed by {@code receivedAt};
 * <b>OD-2</b> a non-positive amount never reaches the ledger; <b>CC-6</b> the previous hash is read
 * fresh from the authoritative list.
 *
 * <p><b>HARDENED 2026-09-17 (independent verification).</b> Five defects land in this class:
 * <ul>
 *   <li><b>MR-5b</b> the per-day accumulator used {@code Long::sum} and WRAPPED: a first action of
 *       {@code Long.MAX_VALUE-10} followed by a 100,000 payment produced a declared
 *       {@code cumulativeDayTotal} of -9,223,372,036,854,675,819, and {@code total > perDayMax} is false
 *       for any wrapped-negative value, so the second action PASSED. It now saturates at
 *       {@code Long.MAX_VALUE} via {@link Math#addExact}, which fails the cadence check instead.</li>
 *   <li><b>OD-7</b> the ledger account key used the raw {@code principalId}, so one principal spelled
 *       {@code acme-corp} and {@code Acme-Corp} got two independent shadow floors, each seeded with its
 *       own opening balance. The key is normalised through the single shared
 *       {@link InvariantVerifier#normalizeId} used by the deny-list comparison.</li>
 *   <li><b>MR-9 / MR-10</b> the cadence bucket was keyed by principal ALONE: USD and JPY minor units
 *       were summed into one number, and, because the LIMIT came from whichever mandate the client
 *       cited, citing a looser mandate raised the cap on spending accumulated under a tighter one. The
 *       bucket is now keyed by (normalised principal, mandate id, currency), so each mandate's spending
 *       in each currency is metered against that mandate's own cap. RESIDUAL, disclosed in README
 *       Limits: two mandates for the same principal are metered SEPARATELY, so there is still no
 *       principal-level aggregate cap across mandates (case MR-7).</li>
 *   <li><b>AV-2</b> nothing marked an approval spent - one approval object authorised five payments.
 *       Witnessed approval ids are now remembered and a second use fails {@code APPROVAL_REPLAYED}.</li>
 *   <li><b>CC-1 / RM-3</b> nothing made an ingest idempotent - a byte-identical action submitted twice
 *       debited the principal twice, and two unrelated actas could cite the same rail transaction.
 *       Witnessed rail transaction ids are now remembered and a second use fails
 *       {@code RAIL_TRANSACTION_REPLAYED}. The idempotency key is the rail transaction id ALONE (spec
 *       4.5: one rail transaction settles one action), which is strictly stronger than a composite key.
 *       An action with NO rail confirmation carries no rail identity and is not deduplicated - stated
 *       in README Limits.</li>
 * </ul>
 */
@Service
public final class ActaStore {

    private final MandateRegistry mandateRegistry;
    private final LedgerBook ledgerBook;
    private final NotarySigner signer;
    private final long maxTimestampSkewSeconds;

    /** The notary clock (four-controls Run 1, manifest D-C). {@link Clock#systemUTC()} unless a
     *  {@code Clock} bean is defined; injectable so a test can plant 23:50 / 00:10 receive times.
     *  Every receive-time rule reads it exactly once per ingest, as before. */
    private final Clock clock;

    /** N7 "destinatario nuevo" (four-controls Run 1, dec-189): the (principal, mandate id, counterparty)
     *  triples, normalised, that appeared in an acta which passed BOTH MANDATE_RESPECTED and
     *  APPROVAL_VALID. Read before an acta is built; written after, and only on that double pass, so a
     *  failed first payment never "launders" a payee. Kept for every known-mandate acta whether or not
     *  the mandate declares the control (a flag turned on in v2 still sees v1's approved payees).
     *  IN MEMORY like every other store here: a restart empties it, so every counterparty reads NEW
     *  again (over-flags, the safe direction). See README Limits. */
    private final java.util.Set<String> counterpartiesSeenUnderMandate = ConcurrentHashMap.newKeySet();

    private final List<ActaRecord> actas = new CopyOnWriteArrayList<>();
    private final Map<String, ActaRecord> byId = new ConcurrentHashMap<>();
    private final Map<String, Long> dayTotalsMinor = new ConcurrentHashMap<>();

    /** N5 "tope movil de velocidad" (four-controls Run 2, dec-189): per bucket (normalised principal,
     *  mandate id across versions, currency), the {@code [receivedAtEpochSecond, amountMinor]} of every
     *  witnessed positive-amount action, pass or fail (the day bucket's convention), in arrival order.
     *  Kept for every known-mandate action whether or not the mandate declares the window, so a window
     *  switched on in v2 sees v1's recent actions. Since four-controls Run 3 the same entries also feed N1
     *  (calendar-month total), so entries older than {@link #WITNESS_ENTRY_RETENTION_SECONDS} (32 days,
     *  was 31 in Run 2) are evicted on the next ingest to the same bucket. IN MEMORY: a restart empties it
     *  and every window and month total restarts at zero (under-counts, the unsafe direction). See README
     *  Limits. {@link #ingest} is synchronized, so plain deques suffice. */
    private final Map<String, java.util.ArrayDeque<long[]>> rollingWindowEntries = new ConcurrentHashMap<>();

    /** How long a witnessed-action entry is kept for N5 and N1 (four-controls Run 3): 32 days. The longest
     *  N5 window is 31 days ({@link MandateRegistry#ROLLING_WINDOW_MAX_SECONDS}); a calendar month in a
     *  zone with a daylight-saving change can last 31 days plus an hour, so 31 days is not enough for N1.
     *  Keeping one day more does not change any N5 sum, which filters by its own window. */
    static final long WITNESS_ENTRY_RETENTION_SECONDS = 32L * 86_400L;

    /** N6 "tope acumulado por destinatario" (four-controls Run 4, dec-189): the same
     *  {@code [receivedAtEpochSecond, amountMinor]} entries as {@link #rollingWindowEntries}, but one bucket
     *  per (normalised principal, mandate id across versions, currency, NORMALISED COUNTERPARTY). Kept for
     *  every known-mandate positive-amount action, pass or fail, whether or not the mandate declares N6, so a
     *  cap switched on by amendment sees the earlier versions' actions. Same retention
     *  ({@link #WITNESS_ENTRY_RETENTION_SECONDS}), evicted on the next ingest to the same bucket (a bucket that
     *  is never paid again keeps its last entries until a restart). IN MEMORY: a restart empties it (under-counts,
     *  the unsafe direction). See README Limits. */
    private final Map<String, java.util.ArrayDeque<long[]>> counterpartyCapEntries = new ConcurrentHashMap<>();
    /** Approval ids already witnessed -> the acta that first used them (AV-2 single use). The key is
     *  SCOPED PER PRINCIPAL since 2026-09-17 20:25 (open item O5) - see {@link #approvalNamespaceKey}. */
    private final Map<String, String> approvalIdFirstUsedBy = new ConcurrentHashMap<>();
    /** Rail transaction ids already witnessed -> the acta that first used them (CC-1 / RM-3). Deliberately
     *  GLOBAL, not per principal: a rail transaction id is issued by the RAIL and is globally unique, so
     *  two principals citing the same one is a genuine double-settlement, not a namespace collision. */
    private final Map<String, String> railTransactionFirstUsedBy = new ConcurrentHashMap<>();
    /** (principal, mandate, clientActionRef) -> the acta that already witnessed it AND the fingerprint of
     *  the action it witnessed, so a RETRIED submission returns the original acta instead of debiting the
     *  principal a second time (SDK/MCP interface finding), while a DIFFERENT action under the same key
     *  is refused instead of silently dropped (finding N4, 2026-09-19). */
    private final Map<String, WitnessedAction> actaIdByClientActionRef = new ConcurrentHashMap<>();
    /** The INGEST FINGERPRINT of every action witnessed WITHOUT a {@code clientActionRef} -> the acta
     *  that witnessed it (finding A24, adversarial false-PASS measurement 2026-09-22). Idempotency used
     *  to exist only if the client remembered to send the key; without it the identical action submitted
     *  twice produced two actas and TWO DEBITS (measured: a balance going 999000000 -> 998000000), and
     *  the second acta reported allPass=true. The retry every HTTP client performs on a timeout was
     *  indistinguishable from a second payment. */
    private final Map<String, String> actaIdByIngestFingerprint = new ConcurrentHashMap<>();
    private final AtomicLong chainSeq = new AtomicLong(0);

    /** What a {@code clientActionRef} key remembers: which acta witnessed it, WHAT action was
     *  witnessed, and WHICH EVIDENCE was attached to it (open-list item R1, 2026-09-20). */
    record WitnessedAction(String actaId, String actionFingerprint, String evidenceFingerprint) {
    }

    /** Refusal code: a {@code clientActionRef} re-used for an action whose content differs from the one
     *  it already witnessed. Answered with HTTP {@value #CLIENT_ACTION_REF_REUSED_HTTP_STATUS}. */
    public static final String CLIENT_ACTION_REF_REUSED = "CLIENT_ACTION_REF_REUSED";
    public static final int CLIENT_ACTION_REF_REUSED_HTTP_STATUS = 409;

    /**
     * Refusal code: a {@code clientActionRef} re-submitted with the SAME action fields but DIFFERENT
     * EVIDENCE - a rail confirmation that has since arrived, or the human approval obtained after the
     * first attempt failed (open-list item R1 of the 2026-09-19 verification, its rows 46 and 53).
     * Until 2026-09-20 that request got {@code 201} and the ORIGINAL acta, and the new evidence was
     * discarded with no code and no error. Answered with HTTP
     * {@value #CLIENT_ACTION_REF_REUSED_HTTP_STATUS}, the same conflict status as a content clash.
     */
    public static final String CLIENT_ACTION_REF_EVIDENCE_DIFFERS = "CLIENT_ACTION_REF_EVIDENCE_DIFFERS";

    /**
     * Refusal code: a byte-identical action (same action fields AND same evidence) re-submitted with NO
     * {@code clientActionRef}, so the notary cannot tell a timeout retry from a genuine second payment
     * (finding A24, 2026-09-22).
     *
     * <p>Answered with the SAME HTTP {@value #CLIENT_ACTION_REF_REUSED_HTTP_STATUS} and the same refusal
     * shape as {@link #CLIENT_ACTION_REF_REUSED} - named token, nothing posted to the ledger, no acta
     * emitted - because it is the same conflict one level down, and a client should not have to learn a
     * second convention for it. It is a DISTINCT TOKEN rather than a reuse of
     * {@code CLIENT_ACTION_REF_REUSED} because there is no clientActionRef in this case and a refusal
     * that names a field the request never carried would send the client looking for the wrong thing.
     *
     * <p>Why REFUSE rather than return the first acta, which is what a present-and-identical
     * {@code clientActionRef} does: with a key the client has SAID the two submissions are one action,
     * so returning the original is answering the question asked. With no key the two submissions are
     * genuinely ambiguous - a retry and a real second payment of the same amount to the same
     * counterparty at the same instant are the same bytes - and silently returning the first acta would
     * refuse to witness a real second payment with no code and no error, which is the same class of
     * defect as the double debit. The escape hatch is in the message: send a {@code clientActionRef}.
     */
    public static final String DUPLICATE_ACTION_NO_CLIENT_ACTION_REF = "DUPLICATE_ACTION_NO_CLIENT_ACTION_REF";

    /** Refusal code (P3-F-2, 2026-10-06): a request carries refusal facts but is not a well-formed refusal
     *  ({@code RefusalFacts.isRefusal}). HTTP 400. */
    public static final String REFUSAL_FACTS_MALFORMED = "REFUSAL_FACTS_MALFORMED";

    /** Refusal code: a string field that is not well-formed UTF-16 (finding N3, 2026-09-19). */
    public static final String INGEST_FIELD_MALFORMED = "INGEST_FIELD_MALFORMED";

    /** Convenience overload (default 24h skew) for direct instantiation outside Spring, e.g. tests. */
    public ActaStore(MandateRegistry mandateRegistry, LedgerBook ledgerBook, NotaryKeyManager keyManager) {
        this(mandateRegistry, ledgerBook, keyManager, "PT24H");
    }

    /** Arity before the injectable clock (2026-09-25): the system UTC clock. */
    public ActaStore(MandateRegistry mandateRegistry, LedgerBook ledgerBook, NotaryKeyManager keyManager,
                     String maxTimestampSkewIso) {
        this(mandateRegistry, ledgerBook, keyManager, maxTimestampSkewIso, Clock.systemUTC());
    }

    /** Spring: uses a {@code Clock} bean when one exists (CoreBeansConfig defines the system UTC clock),
     *  else the system UTC clock. */
    @Autowired
    public ActaStore(MandateRegistry mandateRegistry, LedgerBook ledgerBook, NotaryKeyManager keyManager,
                     @Value("${agent-notary.max-timestamp-skew:PT24H}") String maxTimestampSkewIso,
                     ObjectProvider<Clock> clockProvider) {
        this(mandateRegistry, ledgerBook, keyManager, maxTimestampSkewIso,
                clockProvider.getIfAvailable(Clock::systemUTC));
    }

    /** Direct form with an explicit clock (tests plant receive times with {@code Clock.fixed} or a
     *  mutable test clock). */
    public ActaStore(MandateRegistry mandateRegistry, LedgerBook ledgerBook, NotaryKeyManager keyManager,
                     String maxTimestampSkewIso, Clock clock) {
        this.clock = java.util.Objects.requireNonNull(clock, "clock");
        this.mandateRegistry = mandateRegistry;
        this.ledgerBook = ledgerBook;
        this.signer = keyManager.signer();
        this.maxTimestampSkewSeconds = Duration.parse(maxTimestampSkewIso).getSeconds();
    }

    /** The true previous hash, read FRESH from the authoritative store on every call (CC-6 fix: no
     *  separately-tracked cache field that could drift from the actual last-appended record). */
    private String currentChainHead() {
        return actas.isEmpty() ? ActaCanonical.GENESIS_HASH : actas.get(actas.size() - 1).hash();
    }

    /** Saturating accumulation (MR-5b): an overflowing day total becomes {@code Long.MAX_VALUE}, which
     *  FAILS every finite per-day cap, instead of wrapping negative and passing every cap. */
    static long saturatingAdd(long current, long delta) {
        try {
            return Math.addExact(current, delta);
        } catch (ArithmeticException overflow) {
            return delta > 0 ? Long.MAX_VALUE : Long.MIN_VALUE;
        }
    }

    /** N5 bucket key: normalised principal, mandate id (every version), currency; length-prefixed so no two
     *  distinct triples share a key. No day component: the window has no calendar reset. */
    static String rollingBucketKey(String principalId, String mandateId, String currency) {
        return ActaCanonical.encodeField(InvariantVerifier.normalizeId(principalId))
                + ActaCanonical.encodeField(mandateId)
                + ActaCanonical.encodeField(currency);
    }

    /**
     * N5 window sum: over {@code entries} ({@code [receivedAtEpochSecond, amountMinor]}), the saturating
     * sum (MR-5b: an overflow becomes {@code Long.MAX_VALUE}, which fails every finite cap) and the count
     * of the entries received in {@code (nowEpochSecond - windowSeconds, nowEpochSecond]}. The lower edge
     * is EXCLUSIVE: an action exactly {@code windowSeconds} earlier is out. Package-visible so a test can
     * fire the saturation both ways directly.
     */
    static long[] rollingWindowSums(Iterable<long[]> entries, long nowEpochSecond, long windowSeconds) {
        long total = 0L;
        long count = 0L;
        long lowerExclusive = nowEpochSecond - windowSeconds;
        for (long[] entry : entries) {
            if (entry[0] > lowerExclusive && entry[0] <= nowEpochSecond) {
                total = saturatingAdd(total, entry[1]);
                count++;
            }
        }
        return new long[] {total, count};
    }

    /**
     * N1 month total (four-controls Run 3): over {@code entries} ({@code [receivedAtEpochSecond, amountMinor]}),
     * the saturating sum (MR-5b) of the entries received at or before {@code nowEpochSecond} whose calendar
     * month in {@code zone} equals the month of {@code nowEpochSecond} in {@code zone}. Package-visible so a
     * test can fire it both ways directly.
     */
    static long monthTotal(Iterable<long[]> entries, long nowEpochSecond, java.time.ZoneId zone) {
        java.time.YearMonth month = java.time.YearMonth.from(Instant.ofEpochSecond(nowEpochSecond).atZone(zone));
        long total = 0L;
        for (long[] entry : entries) {
            if (entry[0] <= nowEpochSecond
                    && month.equals(java.time.YearMonth.from(Instant.ofEpochSecond(entry[0]).atZone(zone)))) {
                total = saturatingAdd(total, entry[1]);
            }
        }
        return total;
    }

    /** N6 bucket key: the N5 key plus the normalised counterparty, length-prefixed so no two distinct
     *  quadruples share a key. Package-visible so a test can fire it both ways directly. */
    static String counterpartyCapBucketKey(String principalId, String mandateId, String currency,
                                           String counterpartyId) {
        return rollingBucketKey(principalId, mandateId, currency)
                + ActaCanonical.encodeField(InvariantVerifier.normalizeId(counterpartyId));
    }

    /** The per-day cadence bucket key (MR-9 / MR-10): one bucket per normalised principal, per mandate,
     *  per currency, per notary UTC day. Package-visible so a test can fire it both ways directly. */
    static String dayBucketKey(String principalId, String mandateId, String currency, Instant receivedAt) {
        return InvariantVerifier.normalizeId(principalId) + "|" + mandateId + "|"
                + currency + "|" + receivedAt.truncatedTo(ChronoUnit.DAYS);
    }

    /** The shadow-ledger account key for a principal (OD-7): normalised, so two spellings of one entity
     *  share one floor. Package-visible so a test can fire it both ways directly. */
    static String principalAccountKey(String principalId, String currency) {
        return principalAccountRef(principalId, currency).accountId();
    }

    /** The principal's ledger identity as NAMED FIELDS (PRIVACY-DESIGN change A5). The composed string is
     *  unchanged, so no balance moved; what changed is that the identity is now readable as a field
     *  instead of only as a substring. */
    static LedgerAccountRef principalAccountRef(String principalId, String currency) {
        return LedgerAccountRef.principal(InvariantVerifier.normalizeId(principalId), currency);
    }

    static LedgerAccountRef counterpartyAccountRef(String counterpartyId, String currency) {
        return LedgerAccountRef.counterparty(counterpartyId, currency);
    }

    /**
     * The key the single-use approval check is tracked under (open item O5, attack N6).
     *
     * <p>Until 2026-09-17 20:25 this was the approval id ALONE, i.e. a GLOBAL namespace across every
     * tenant of the notary. Measured: tenant A uses {@code approval-1}; tenant B then presents its OWN,
     * legitimately issued {@code approval-1} on its own mandate and is refused {@code APPROVAL_REPLAYED}.
     * Approval ids are issued by each principal's own approval system, so collisions are expected and
     * {@code approval-1} is exactly what a first integration produces - meaning ANY party could burn any
     * approval id for everyone else, a cross-tenant denial of service. The namespace is the PRINCIPAL,
     * which is who issues the approval; scoping to the mandate instead would let one principal replay the
     * same human approval across its own mandates, which is the hole AV-2 closed.
     */
    static String approvalNamespaceKey(String principalIdOrNull, String approvalId) {
        String principal = principalIdOrNull == null ? "UNKNOWN_PRINCIPAL"
                : InvariantVerifier.normalizeId(principalIdOrNull);
        return principal + "|" + InvariantVerifier.normalizeId(approvalId);
    }

    /**
     * The key a client-supplied idempotency reference is tracked under.
     *
     * <p><b>FIXED 2026-09-20 (open-list item R2 of the 2026-09-19 verification, its row 48).</b> The
     * principal is GONE from this key. It was derived from the mandate LOOKUP, so an action citing a
     * mandate VERSION that does not exist made the lookup miss, the principal half fall back to the
     * literal {@code UNKNOWN_PRINCIPAL}, and the key FORK: the conflict check then looked in an empty
     * slot and witnessed a SECOND acta under a reference already in use. The principal never carried
     * any scoping information anyway - a mandate id is globally unique in {@code MandateRegistry} (a
     * single {@code mandate-N} sequence) and a mandate has exactly one principal, so {@code mandateId}
     * already scopes the reference strictly more precisely. Nothing derived from a lookup that can
     * MISS is left in this key.
     *
     * <p><b>FIXED 2026-09-19 (fresh-context verification of 2026-09-17 21:45, finding N5 / attack V14).</b>
     * Until this change the key was {@code normalizeId(principal) | normalizeId(ref)}. Measured: one
     * principal submitting {@code invoice-1} under its FIRST mandate and then {@code invoice-1} under its
     * SECOND mandate got the first acta back for the second, genuinely different action - never witnessed,
     * no ledger move, no error - and {@code INVOICE-1} collapsed onto {@code invoice-1} the same way. Two
     * causes, two fixes: the MANDATE ID is now part of the key (a client's refs are naturally scoped to
     * the mandate it is acting under; two mandates are two authorisations), and the ref is NOT normalised
     * (an idempotency key is opaque bytes - case-folding it merged two distinct keys). The mandate
     * VERSION is deliberately not in the key: a retry citing a different version is caught by the
     * content check in {@link #ingest} and refused, not silently deduplicated.
     */
    static String clientActionRefKey(String mandateIdOrNull, String clientActionRef) {
        // Length-prefixed (the v3 canonical framing), so a '|' inside a ref cannot alias another key.
        return ActaCanonical.encodeField(mandateIdOrNull) + ActaCanonical.encodeField(clientActionRef);
    }

    /**
     * The ACTION a request describes, as one unambiguous string (finding N4, 2026-09-19): mandate id and
     * version, action type, counterparty, amount, currency, rail reference, agent intent hash and the
     * client's {@code occurredAt}. A retry repeats all of these byte for byte; a different action does
     * not. The EVIDENCE attachments - {@code railTimestamp}, {@code railConfirmation},
     * {@code humanApproval} - are deliberately NOT part of it: they are what the action is EVIDENCED by,
     * not what it IS. They are fingerprinted separately, by {@link #evidenceFingerprint}, and a
     * difference there is its own refusal ({@link #CLIENT_ACTION_REF_EVIDENCE_DIFFERS}) rather than
     * being silently dropped - see the note on that constant. Package-visible so a test can fire it
     * both ways.
     */
    static String actionFingerprint(ActionEventRequest r) {
        return ActaCanonical.encodeField(r.mandateId())
                + ActaCanonical.encodeField(Integer.toString(r.mandateVersion()))
                + ActaCanonical.encodeField(r.actionType())
                + ActaCanonical.encodeField(r.counterpartyId())
                + ActaCanonical.encodeField(Long.toString(r.amountMinor()))
                + ActaCanonical.encodeField(r.currency())
                + ActaCanonical.encodeField(r.railReference())
                + ActaCanonical.encodeField(r.agentIntentHash())
                + ActaCanonical.encodeField(r.occurredAt() == null ? null : r.occurredAt().toString())
                + refusalFingerprint(r.refusal());
    }

    /** P3-F-2 (2026-10-06): the refusal facts are part of WHAT a refusal is, so a clientActionRef re-used for a
     *  refusal with different facts is {@link #CLIENT_ACTION_REF_REUSED}, not a silent replay of the first receipt.
     *  Empty for every non-refusal request, so their fingerprints are byte-identical to before. */
    private static String refusalFingerprint(ActionEventRequest.RefusalRequest refusal) {
        if (refusal == null) {
            return "";
        }
        return ActaCanonical.encodeField("refusal")
                + ActaCanonical.encodeField(refusal.code())
                + ActaCanonical.encodeField(Long.toString(refusal.attemptedAmountMinor()))
                + ActaCanonical.encodeField(refusal.attemptedAsset())
                + ActaCanonical.encodeField(refusal.ledgerEventRef());
    }

    /**
     * The EVIDENCE a request attaches to its action, as one unambiguous string (open-list item R1,
     * 2026-09-20): the rail timestamp, every field of the rail confirmation and every field of the
     * human approval.
     *
     * <p>ACTA-SPEC-v0 section 3 lists the evidence inputs - the agent's signed intent, the rail's
     * signed confirmation, the human approval if required - as CONTENTS OF THE RECORD. Two
     * submissions whose evidence differs therefore ask for two different records, so answering the
     * second with the first record's bytes is a wrong answer, which is what this build did until
     * 2026-09-20 (verifier rows 46 and 53: 201, the original acta, the new approval absorbed, no
     * code, no error). The spec does not define {@code clientActionRef} at all, so the choice between
     * REFUSING and witnessing an AMENDMENT record is not settled by it. This build REFUSES, because
     * section 2 defines amendment for MANDATES only - there is no acta-amendment shape, no
     * {@code supersedesActaId} field and no chain-audit rule for one - and inventing that shape here
     * would be a product decision taken inside an implementation; because the chain is append-only
     * and signed, so an amendment record is a permanent new type clients would immediately depend on,
     * while a 409 is a door a later amendment feature can still open; and because a refusal loses
     * nothing - the client keeps its evidence and is told which part differed. The one spec sentence
     * that would settle it either way is quoted in the 2026-09-20 handoff.
     *
     * <p>Package-visible so a test can fire it both ways.
     */
    static String evidenceFingerprint(ActionEventRequest r) {
        StringBuilder fingerprint = new StringBuilder();
        fingerprint.append(ActaCanonical.encodeField(
                r.railTimestamp() == null ? null : r.railTimestamp().toString()));
        ActionEventRequest.RailConfirmationRequest rail = r.railConfirmation();
        fingerprint.append(ActaCanonical.encodeField(rail == null ? null : rail.railTransactionId()))
                .append(ActaCanonical.encodeField(rail == null ? null : Long.toString(rail.amountMinor())))
                .append(ActaCanonical.encodeField(rail == null ? null : rail.currency()))
                .append(ActaCanonical.encodeField(rail == null ? null : rail.counterpartyId()));
        ActionEventRequest.HumanApprovalRequest approval = r.humanApproval();
        fingerprint.append(ActaCanonical.encodeField(approval == null ? null : approval.approvalId()))
                .append(ActaCanonical.encodeField(approval == null ? null : approval.approverId()))
                .append(ActaCanonical.encodeField(
                        approval == null || approval.approvedAt() == null ? null : approval.approvedAt().toString()))
                .append(ActaCanonical.encodeField(
                        approval == null || approval.validUntil() == null ? null : approval.validUntil().toString()))
                .append(ActaCanonical.encodeField(approval == null ? null : approval.mandateId()))
                .append(ActaCanonical.encodeField(
                        approval == null ? null : Integer.toString(approval.mandateVersion())))
                .append(ActaCanonical.encodeField(approval == null ? null : approval.counterpartyId()))
                .append(ActaCanonical.encodeField(
                        approval == null ? null : Long.toString(approval.amountMinor())))
                .append(ActaCanonical.encodeField(approval == null ? null : approval.currency()))
                .append(ActaCanonical.encodeField(approval == null ? null : approval.approvalSignature()));
        return fingerprint.toString();
    }

    /** Which evidence slots a request carries, in words, so a refusal can NAME what differed instead
     *  of printing an opaque fingerprint (which would also put client data in an error body). */
    private static String evidenceDescription(ActionEventRequest r) {
        List<String> present = new java.util.ArrayList<>();
        if (r.railTimestamp() != null) {
            present.add("railTimestamp");
        }
        if (r.railConfirmation() != null) {
            present.add("railConfirmation");
        }
        if (r.humanApproval() != null) {
            present.add("humanApproval");
        }
        return present.isEmpty() ? "none" : String.join(", ", present);
    }

    public synchronized ActaRecord ingest(ActionEventRequest request) {
        // FIXED 2026-09-20 (open-list item R4): this check has to run BEFORE the registry lookup.
        // A null mandateId reached MandateRegistry.findVersion(null), which threw a
        // NullPointerException and surfaced as HTTP 500 - the notary telling an integrator that IT is
        // broken when the integrator sent a bad request. requirePresent covered currency,
        // counterpartyId and actionType but not the mandate id, and the lookup happened first.
        requirePresent("mandateId", request.mandateId());
        Mandate mandateOrNull = mandateRegistry.findVersion(request.mandateId(), request.mandateVersion()).orElse(null);

        // ---- Refusals, ALL of them BEFORE any ledger mutation or day-bucket increment. ----
        // Witness mode still never refuses an action because a RULE would fail; these refuse inputs that
        // are not a well-formed action at all. Until 2026-09-17 20:25 a null currency reached
        // LedgerBook.post, mutated two account balances under an account id containing the literal
        // "null", and only then threw - leaving the ledger changed and no acta to show for it.
        requirePresent("currency", request.currency());
        requirePresent("counterpartyId", request.counterpartyId());
        requirePresent("actionType", request.actionType());
        // N3 (2026-09-19): every client string that reaches the canonical facts must be well-formed
        // UTF-16, because the canonical encoding now REFUSES an unpaired surrogate (it used to be silently
        // turned into '?', so three different values hashed identically). Refused HERE, before anything is
        // posted, so the refusal is a 400 with a name and not a 500 from inside the builder.
        requireWellFormed("mandateId", request.mandateId());
        requireWellFormed("actionType", request.actionType());
        requireWellFormed("counterpartyId", request.counterpartyId());
        requireWellFormed("currency", request.currency());
        requireWellFormed("railReference", request.railReference());
        requireWellFormed("agentIntentHash", request.agentIntentHash());
        requireWellFormed("clientActionRef", request.clientActionRef());
        if (request.railConfirmation() != null) {
            requireWellFormed("railConfirmation.railTransactionId", request.railConfirmation().railTransactionId());
            requireWellFormed("railConfirmation.currency", request.railConfirmation().currency());
            requireWellFormed("railConfirmation.counterpartyId", request.railConfirmation().counterpartyId());
        }
        if (request.humanApproval() != null) {
            requireWellFormed("humanApproval.approvalId", request.humanApproval().approvalId());
            requireWellFormed("humanApproval.approverId", request.humanApproval().approverId());
            requireWellFormed("humanApproval.mandateId", request.humanApproval().mandateId());
            requireWellFormed("humanApproval.counterpartyId", request.humanApproval().counterpartyId());
            requireWellFormed("humanApproval.currency", request.humanApproval().currency());
        }
        if (request.refusal() != null) {
            requireWellFormed("refusal.code", request.refusal().code());
            requireWellFormed("refusal.attemptedAsset", request.refusal().attemptedAsset());
            requireWellFormed("refusal.ledgerEventRef", request.refusal().ledgerEventRef());
        }
        refuseIfIdentifierLooksLikePersonalData("counterpartyId", request.counterpartyId());
        if (request.humanApproval() != null) {
            refuseIfIdentifierLooksLikePersonalData("humanApproval.approverId", request.humanApproval().approverId());
        }
        if (mandateOrNull != null) {
            refuseIfIdentifierLooksLikePersonalData("the mandate's principalId", mandateOrNull.principalId());
        }

        // ---- Idempotency (SDK/MCP interface finding): a RETRY must not become a second payment. ----
        String principalIdOrNull = mandateOrNull != null ? mandateOrNull.principalId() : null;
        String clientActionRef = blankToNull(request.clientActionRef());
        String clientActionRefKey = clientActionRef == null ? null
                : clientActionRefKey(request.mandateId(), clientActionRef);
        String actionFingerprint = clientActionRef == null ? null : actionFingerprint(request);
        String evidenceFingerprint = clientActionRef == null ? null : evidenceFingerprint(request);
        if (clientActionRefKey != null) {
            WitnessedAction existing = actaIdByClientActionRef.get(clientActionRefKey);
            if (existing != null) {
                // FIXED 2026-09-19 (finding N4 / attack V13). Until this change ANY repeat of the key
                // returned the first acta: a second, genuinely DIFFERENT action (vendor-ATTACK / 9,999
                // after vendor-idem / 3,000 under the same ref) got HTTP 201 with the FIRST acta - never
                // witnessed, no ledger move, no acta, no error. A key that is re-used for different
                // content is a conflict, and a notary that answers a conflict with someone else's receipt
                // is not witnessing. Refused by name, nothing posted, nothing appended.
                if (!existing.actionFingerprint().equals(actionFingerprint)) {
                    throw new IngestRefusedException(CLIENT_ACTION_REF_REUSED,
                            CLIENT_ACTION_REF_REUSED + ": clientActionRef " + clientActionRef + " was already used "
                                    + "by acta " + existing.actaId() + " for a DIFFERENT action (one or more of mandate "
                                    + "id/version, actionType, counterpartyId, amountMinor, currency, railReference, "
                                    + "agentIntentHash, occurredAt differ). A retry must repeat the original request; "
                                    + "a new action needs a new clientActionRef. Nothing was posted to the ledger and "
                                    + "no acta was emitted.",
                            CLIENT_ACTION_REF_REUSED_HTTP_STATUS);
                }
                // FIXED 2026-09-20 (open-list item R1, verifier rows 46 and 53 - "the worst residual").
                // Same action fields, DIFFERENT evidence: a rail confirmation that has since arrived,
                // or the human approval the client obtained after the first attempt FAILED. That used
                // to return 201 with the ORIGINAL acta and absorb the evidence with no code and no
                // error, so the only escape was to know to mint a new reference. Refused by name, with
                // the evidence slots of both submissions stated. See evidenceFingerprint for why this
                // is a refusal and not an amendment record.
                if (!existing.evidenceFingerprint().equals(evidenceFingerprint)) {
                    throw new IngestRefusedException(CLIENT_ACTION_REF_EVIDENCE_DIFFERS,
                            CLIENT_ACTION_REF_EVIDENCE_DIFFERS + ": clientActionRef " + clientActionRef
                                    + " already witnessed this exact action as acta " + existing.actaId()
                                    + ", but with DIFFERENT evidence attached. Evidence now supplied: "
                                    + evidenceDescription(request) + ". An acta seals its evidence at "
                                    + "signing time and this build has no amendment record, so accepting "
                                    + "this would silently DISCARD what you just sent (railTimestamp, "
                                    + "railConfirmation, humanApproval). Submit the action once with the "
                                    + "evidence you have, or use a new clientActionRef for a new action. "
                                    + "Nothing was posted to the ledger and no acta was emitted.",
                            CLIENT_ACTION_REF_REUSED_HTTP_STATUS);
                }
                // Return the ORIGINAL acta, byte for byte. No ledger post, no day-bucket increment, no new
                // chain link - the second request witnessed nothing new.
                return byId.get(existing.actaId());
            }
        }

        // A24, 2026-09-22: no clientActionRef, so fall back to a fingerprint of the submission itself.
        // Same two components the keyed path already uses, so there is one definition of "the same
        // action" in this class and not two.
        String ingestFingerprint = clientActionRef != null ? null
                : actionFingerprint(request) + evidenceFingerprint(request);
        if (ingestFingerprint != null) {
            String alreadyWitnessedBy = actaIdByIngestFingerprint.get(ingestFingerprint);
            if (alreadyWitnessedBy != null) {
                throw new IngestRefusedException(DUPLICATE_ACTION_NO_CLIENT_ACTION_REF,
                        DUPLICATE_ACTION_NO_CLIENT_ACTION_REF + ": this exact action, with this exact "
                                + "evidence, was already witnessed as acta " + alreadyWitnessedBy
                                + ", and this submission carries no clientActionRef, so the notary cannot "
                                + "tell a retry after a timeout from a genuine second payment. Accepting "
                                + "it would debit the principal twice for what may be one action. If this "
                                + "IS a retry, nothing further is needed - acta " + alreadyWitnessedBy
                                + " is the receipt. If it is genuinely a SECOND payment, re-submit it "
                                + "with a distinct clientActionRef, which is what makes the two "
                                + "distinguishable. Nothing was posted to the ledger and no acta was "
                                + "emitted.",
                        CLIENT_ACTION_REF_REUSED_HTTP_STATUS);
            }
        }

        // receivedAt: the notary's OWN clock, captured ONCE and used as the embedded notaryTimestamp, as
        // the authoritative input to the per-day cadence bucket, as the TIMESTAMP_SKEW reference, and
        // (since 2026-09-17, MR-3) as the instant the mandate validity window is evaluated at -- never
        // derived from anything the caller supplied. Whole seconds since the v3 bump (PRIVACY-DESIGN A4);
        // the SAME value is embedded in the acta and used for every rule, so stored == hashed == evaluated.
        Instant receivedAt = ActaCanonical.toNotarySecond(clock.instant());
        Instant occurredAt = request.occurredAt() != null ? request.occurredAt() : receivedAt;

        ActionEventCore event = new ActionEventCore(request.actionType(), request.counterpartyId(),
                request.amountMinor(), request.currency(), request.railReference(), request.agentIntentHash(), occurredAt);

        // P3-F-2 (2026-10-06): refusal facts are accepted only for a well-formed refusal (actionType "refusal",
        // amountMinor 0, attemptedAmountMinor >= 1, non-empty code, attemptedAsset and ledgerEventRef). Refused HERE,
        // before any ledger or total is touched and before any id is registered, so it is a named 400 and not a 500
        // from inside the builder. A refusal's amountMinor is 0, so the ledger and the four totals below are never
        // booked for it (the `amountMinor > 0` branches); the acta still takes the next chain seq like any other.
        com.agentnotary.core.model.RefusalFacts refusalOrNull =
                request.refusal() == null ? null : request.refusal().toFacts();
        // T-FZ-01 A4 (verifier 2026-10-06): and the converse - an event whose actionType is "refusal" must carry the
        // refusal object, or the notary would book its amount as a payment and mint an acta its own format gate
        // (ActaCanonical.formatRejectionReasonOrNull, ACTA_REFUSAL_OBJECT_MISSING) refuses.
        if ((refusalOrNull != null
                || com.agentnotary.core.model.RefusalFacts.ACTION_TYPE.equals(event.actionType()))
                && !com.agentnotary.core.model.RefusalFacts.isRefusal(event, refusalOrNull)) {
            throw new IngestRefusedException(REFUSAL_FACTS_MALFORMED,
                    REFUSAL_FACTS_MALFORMED + ": refusal facts are accepted only with actionType \""
                            + com.agentnotary.core.model.RefusalFacts.ACTION_TYPE + "\", amountMinor 0, "
                            + "refusal.attemptedAmountMinor >= 1 and a non-empty refusal.code, refusal.attemptedAsset "
                            + "and refusal.ledgerEventRef. Conversely, an event whose actionType is \""
                            + com.agentnotary.core.model.RefusalFacts.ACTION_TYPE + "\" must carry the refusal object. "
                            + "Nothing was posted to the ledger and no acta was emitted.");
        }

        RailConfirmation railConfirmation = request.railConfirmation() == null ? null
                : new RailConfirmation(request.railConfirmation().railTransactionId(), request.railConfirmation().amountMinor(),
                        request.railConfirmation().currency(), request.railConfirmation().counterpartyId());
        HumanApproval approval = request.humanApproval() == null ? null
                : new HumanApproval(request.humanApproval().approvalId(), request.humanApproval().approverId(),
                        request.humanApproval().approvedAt(), request.humanApproval().validUntil(),
                        request.humanApproval().mandateId(), request.humanApproval().mandateVersion(),
                        request.humanApproval().counterpartyId(), request.humanApproval().amountMinor(),
                        request.humanApproval().currency(), request.humanApproval().approvalSignature());

        String actaId = "acta-" + UUID.randomUUID();

        // Single-use observations, taken BEFORE this acta is recorded as a user of either id. A blank id
        // is NOT registered as used: it is refused on its own by InvariantVerifier (APPROVAL_ID_MISSING /
        // RAIL_TRANSACTION_ID_MISSING), and registering "" would make every later blank id look replayed
        // for the wrong reason.
        String approvalKey = approval == null || isBlank(approval.approvalId()) ? null
                : approvalNamespaceKey(principalIdOrNull, approval.approvalId());
        boolean approvalFirstUse = approvalKey == null || !approvalIdFirstUsedBy.containsKey(approvalKey);
        String railKey = railConfirmation == null ? null : InvariantVerifier.normalizeId(railConfirmation.railTransactionId());
        boolean railTransactionFirstUse = isBlank(railKey) || !railTransactionFirstUsedBy.containsKey(railKey);

        LedgerEffect ledgerEffect;
        long cumulativeDayTotal;
        if (mandateOrNull != null) {
            LedgerAccountRef debitRef = principalAccountRef(mandateOrNull.principalId(), event.currency());
            LedgerAccountRef creditRef = counterpartyAccountRef(event.counterpartyId(), event.currency());
            String debitAccount = debitRef.accountId();
            String creditAccount = creditRef.accountId();
            ledgerBook.openIfAbsent(debitAccount, mandateOrNull.openingBalanceMinor());
            ledgerBook.openIfAbsent(creditAccount, 0L);

            // UTC day bucket, keyed by the notary's OWN receive time (MR-1 fix), never the client-
            // controlled occurredAt -- otherwise a client could evade the per-day limit by declaring
            // different "days" for actions that really happened seconds apart -- and split per mandate
            // and per currency (MR-9 / MR-10 fix) so a cited mandate's own cap meters its own spending.
            String dayKey = dayBucketKey(mandateOrNull.principalId(), mandateOrNull.mandateId(),
                    event.currency(), receivedAt);

            if (event.amountMinor() > 0) {
                boolean isRefund = "refund".equalsIgnoreCase(event.actionType());
                ledgerEffect = isRefund
                        ? ledgerBook.post(creditRef, debitRef, event.amountMinor(), event.currency(), occurredAt)
                        : ledgerBook.post(debitRef, creditRef, event.amountMinor(), event.currency(), occurredAt);
                cumulativeDayTotal = dayTotalsMinor.merge(dayKey, event.amountMinor(), ActaStore::saturatingAdd);
            } else {
                // OD-2 fix: a non-positive amount never reaches the ledger (it would otherwise flip
                // which leg loses money -- see InvariantVerifier.noOverdraft's OD-1 fix javadoc). The
                // acta is still emitted; MANDATE_RESPECTED fails it with INVALID_AMOUNT. The reported
                // ledger effect reflects NO real movement (current balances, unchanged), and the day
                // total is read without being mutated by an amount we are refusing to post.
                long debitBalance = ledgerBook.balanceOf(debitAccount);
                long creditBalance = ledgerBook.balanceOf(creditAccount);
                ledgerEffect = new LedgerEffect(debitRef, creditRef, debitBalance, debitBalance,
                        creditBalance, creditBalance);
                cumulativeDayTotal = dayTotalsMinor.getOrDefault(dayKey, 0L);
            }
        } else {
            // Mandate reference is unknown: we do NOT attribute a real money movement to an unidentified
            // principal. The acta still records the attempt and fails MANDATE_RESPECTED with
            // MANDATE_VERSION_UNKNOWN; the ledger is left untouched. NOTE (2026-09-17): because
            // MONEY_CONSERVATION is now bound to the declared amount, an unknown-mandate acta with a
            // positive declared amount ALSO fails MONEY_CONSERVATION -- correctly: the record does not
            // account for the money it declares.
            ledgerEffect = new LedgerEffect(LedgerAccountRef.principal("UNKNOWN", event.currency()),
                    counterpartyAccountRef(event.counterpartyId(), event.currency()), 0L, 0L, 0L, 0L);
            cumulativeDayTotal = Math.max(event.amountMinor(), 0L);
        }

        // N5 (four-controls Run 2): the rolling window INCLUDES this action BEFORE the verdict, like the day
        // total. Keyed by the notary clock (receivedAt), never occurredAt. Recorded, never refused.
        Long rollingWindowTotal = null;
        Integer rollingWindowCount = null;
        // N1 (four-controls Run 3): the calendar-month total, from the same entries, including this action.
        Long monthTotal = null;
        if (mandateOrNull != null) {
            java.util.ArrayDeque<long[]> entries = rollingWindowEntries.computeIfAbsent(
                    rollingBucketKey(mandateOrNull.principalId(), mandateOrNull.mandateId(), event.currency()),
                    key -> new java.util.ArrayDeque<>());
            long nowSecond = receivedAt.getEpochSecond();
            long evictAtOrBefore = nowSecond - WITNESS_ENTRY_RETENTION_SECONDS;
            while (!entries.isEmpty() && entries.peekFirst()[0] <= evictAtOrBefore) {
                entries.pollFirst();
            }
            if (event.amountMinor() > 0) {
                entries.addLast(new long[] {nowSecond, event.amountMinor()});
            }
            if (mandateOrNull.rollingWindowSeconds() != null) {
                long[] sums = rollingWindowSums(entries, nowSecond, mandateOrNull.rollingWindowSeconds());
                rollingWindowTotal = sums[0];
                rollingWindowCount = (int) Math.min(sums[1], Integer.MAX_VALUE);
            }
            if (mandateOrNull.capTimeZone() != null) {
                monthTotal = monthTotal(entries, nowSecond, java.time.ZoneId.of(mandateOrNull.capTimeZone()));
            }
        }

        // N6 (four-controls Run 4): the per-counterparty total over the declared period, including this action,
        // BEFORE the verdict. Same notary clock and saturating sums as N5 (ROLLING) or N1 (CALENDAR_MONTH).
        Long counterpartyPeriodTotal = null;
        if (mandateOrNull != null) {
            java.util.ArrayDeque<long[]> cpEntries = counterpartyCapEntries.computeIfAbsent(
                    counterpartyCapBucketKey(mandateOrNull.principalId(), mandateOrNull.mandateId(), event.currency(),
                            event.counterpartyId()),
                    key -> new java.util.ArrayDeque<>());
            long nowSecond = receivedAt.getEpochSecond();
            long evictAtOrBefore = nowSecond - WITNESS_ENTRY_RETENTION_SECONDS;
            while (!cpEntries.isEmpty() && cpEntries.peekFirst()[0] <= evictAtOrBefore) {
                cpEntries.pollFirst();
            }
            if (event.amountMinor() > 0) {
                cpEntries.addLast(new long[] {nowSecond, event.amountMinor()});
            }
            if (mandateOrNull.perCounterpartyMaxMinor() != null) {
                if (com.agentnotary.core.model.MandateSnapshot.PER_COUNTERPARTY_PERIOD_ROLLING.equals(
                        mandateOrNull.perCounterpartyPeriod()) && mandateOrNull.perCounterpartyRollingSeconds() != null) {
                    counterpartyPeriodTotal = rollingWindowSums(cpEntries, nowSecond,
                            mandateOrNull.perCounterpartyRollingSeconds())[0];
                } else if (com.agentnotary.core.model.MandateSnapshot.PER_COUNTERPARTY_PERIOD_CALENDAR_MONTH.equals(
                        mandateOrNull.perCounterpartyPeriod()) && mandateOrNull.capTimeZone() != null) {
                    counterpartyPeriodTotal = monthTotal(cpEntries, nowSecond,
                            java.time.ZoneId.of(mandateOrNull.capTimeZone()));
                }
            }
        }

        // N7 (four-controls Run 1): read the seen-registry BEFORE building. The observation is only
        // recorded (and only moves the acta to v5) when the mandate declares the control.
        String counterpartySeenKey = mandateOrNull == null ? null
                : counterpartySeenKey(mandateOrNull.principalId(), mandateOrNull.mandateId(), event.counterpartyId());
        Boolean counterpartyNewUnderMandate =
                mandateOrNull != null && Boolean.TRUE.equals(mandateOrNull.newCounterpartyRequiresApproval())
                        ? !counterpartiesSeenUnderMandate.contains(counterpartySeenKey) : null;

        long seq = chainSeq.incrementAndGet();
        String previousHash = currentChainHead();

        ActaRecord acta = ActaBuilder.build(actaId, receivedAt, request.railTimestamp(),
                mandateOrNull != null ? mandateOrNull.snapshot() : null, event, railConfirmation, approval,
                cumulativeDayTotal, ledgerEffect, maxTimestampSkewSeconds, previousHash, seq, signer,
                approvalFirstUse, railTransactionFirstUse,
                ActaCanonical.newActaSalt(),
                // EVIDENCE-GRADE-POLICY ACTION A4. This path can only ever produce CLIENT_SUPPLIED, and
                // that is the honest value: the rail confirmation arrives in the SAME request body as the
                // intent it is supposed to corroborate. No rail adapter exists yet, so nothing here can
                // produce NOTARY_FETCHED - stated in the README rather than implied by a constant.
                ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED,
                clientActionRef, counterpartyNewUnderMandate, rollingWindowTotal, rollingWindowCount, monthTotal,
                counterpartyPeriodTotal, refusalOrNull);

        // Register the ids as witnessed AFTER building, so this acta itself is the first user, and every
        // LATER one carrying the same id is refused. Registration happens whether or not this acta
        // passed: an id that has been seen has been seen, and a failed first attempt must not leave the
        // id free for a second, successful replay.
        if (approvalKey != null) {
            approvalIdFirstUsedBy.putIfAbsent(approvalKey, actaId);
        }
        if (!isBlank(railKey)) {
            railTransactionFirstUsedBy.putIfAbsent(railKey, actaId);
        }
        if (clientActionRefKey != null) {
            actaIdByClientActionRef.putIfAbsent(clientActionRefKey,
                    new WitnessedAction(actaId, actionFingerprint, evidenceFingerprint));
        }
        // A24: registered whether or not this acta passed, for the same reason the approval and rail ids
        // are - an action that has been witnessed has been witnessed, and a failed first attempt must
        // not leave the fingerprint free for a silent second debit.
        if (ingestFingerprint != null) {
            actaIdByIngestFingerprint.putIfAbsent(ingestFingerprint, actaId);
        }

        // N7: a counterparty becomes SEEN only through an acta that passed BOTH authority checks
        // (mandate respected AND approval valid). Witness mode: nothing here refuses or un-posts.
        if (counterpartySeenKey != null && verdictPassed(acta, InvariantVerifier.MANDATE_RESPECTED)
                && verdictPassed(acta, InvariantVerifier.APPROVAL_VALID)) {
            counterpartiesSeenUnderMandate.add(counterpartySeenKey);
        }

        actas.add(acta);
        byId.put(actaId, acta);
        return acta;
    }

    private static boolean verdictPassed(ActaRecord acta, String rule) {
        return acta.verdicts().stream().anyMatch(v -> rule.equals(v.rule()) && v.pass());
    }

    /** N7 key: normalised principal, mandate id (every version), normalised counterparty, each
     *  length-prefixed so no two distinct triples share a key. */
    static String counterpartySeenKey(String principalId, String mandateId, String counterpartyId) {
        return ActaCanonical.encodeField(InvariantVerifier.normalizeId(principalId))
                + ActaCanonical.encodeField(mandateId)
                + ActaCanonical.encodeField(InvariantVerifier.normalizeId(counterpartyId));
    }

    /** Refuses a missing mandatory field BEFORE any ledger mutation. */
    private static void requirePresent(String fieldName, String value) {
        if (value == null || value.isBlank()) {
            throw new IngestRefusedException("INGEST_FIELD_MISSING",
                    "INGEST_FIELD_MISSING: " + fieldName + " is required and was null or blank. Nothing was "
                            + "posted to the ledger and no acta was emitted. (Before 2026-09-17 20:25 a null "
                            + "currency reached the ledger, mutated two account balances under an account id "
                            + "containing the literal \"null\", and only then failed.)");
        }
    }

    /** Refuses a string that is not well-formed UTF-16 (finding N3) BEFORE any ledger mutation. A null
     *  is not malformed - presence is {@link #requirePresent}'s job. */
    private static void requireWellFormed(String fieldName, String valueOrNull) {
        if (!ActaCanonical.isWellFormedUtf16(valueOrNull)) {
            throw new IngestRefusedException(INGEST_FIELD_MALFORMED,
                    INGEST_FIELD_MALFORMED + ": " + fieldName + " contains an unpaired UTF-16 surrogate and is not a "
                            + "well-formed string. The canonical form refuses it (" + ActaCanonical.MALFORMED_STRING_CODE
                            + "), because the UTF-8 encoder would silently replace it with '?' and two different "
                            + "values would hash identically. Nothing was posted to the ledger and no acta was emitted.");
        }
    }

    private static void refuseIfIdentifierLooksLikePersonalData(String fieldName, String value) {
        String reason = IdentifierPrivacyGuard.refusalReasonOrNull(fieldName, value);
        if (reason != null) {
            throw new IngestRefusedException(IdentifierPrivacyGuard.REFUSAL_CODE, reason);
        }
    }

    private static String blankToNull(String s) {
        return s == null || s.isBlank() ? null : s;
    }

    public Optional<ActaRecord> find(String actaId) {
        return Optional.ofNullable(byId.get(actaId));
    }

    public List<ActaRecord> all() {
        return List.copyOf(actas);
    }

    /** Full-chain audit INCLUDING signature verification: the notary's own public key is supplied, so a
     *  stored record whose signature no longer matches is caught as well as one whose facts were
     *  rewritten (2026-09-17 ChainAuditor fix). */
    public ChainAuditor.AuditResult auditChain() {
        return ChainAuditor.audit(all(), Base64.getDecoder().decode(signer.publicKeyBase64()));
    }

    private static boolean isBlank(String s) {
        return s == null || s.isBlank();
    }
}
