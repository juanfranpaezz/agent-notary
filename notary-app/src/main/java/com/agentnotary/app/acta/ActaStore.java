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

    private final List<ActaRecord> actas = new CopyOnWriteArrayList<>();
    private final Map<String, ActaRecord> byId = new ConcurrentHashMap<>();
    private final Map<String, Long> dayTotalsMinor = new ConcurrentHashMap<>();
    /** Approval ids already witnessed -> the acta that first used them (AV-2 single use). The key is
     *  SCOPED PER PRINCIPAL since 2026-09-17 20:25 (open item O5) - see {@link #approvalNamespaceKey}. */
    private final Map<String, String> approvalIdFirstUsedBy = new ConcurrentHashMap<>();
    /** Rail transaction ids already witnessed -> the acta that first used them (CC-1 / RM-3). Deliberately
     *  GLOBAL, not per principal: a rail transaction id is issued by the RAIL and is globally unique, so
     *  two principals citing the same one is a genuine double-settlement, not a namespace collision. */
    private final Map<String, String> railTransactionFirstUsedBy = new ConcurrentHashMap<>();
    /** (principal, clientActionRef) -> the acta that already witnessed it, so a RETRIED submission returns
     *  the original acta instead of debiting the principal a second time (SDK/MCP interface finding). */
    private final Map<String, String> actaIdByClientActionRef = new ConcurrentHashMap<>();
    private final AtomicLong chainSeq = new AtomicLong(0);

    /** Convenience overload (default 24h skew) for direct instantiation outside Spring, e.g. tests. */
    public ActaStore(MandateRegistry mandateRegistry, LedgerBook ledgerBook, NotaryKeyManager keyManager) {
        this(mandateRegistry, ledgerBook, keyManager, "PT24H");
    }

    @Autowired
    public ActaStore(MandateRegistry mandateRegistry, LedgerBook ledgerBook, NotaryKeyManager keyManager,
                     @Value("${agent-notary.max-timestamp-skew:PT24H}") String maxTimestampSkewIso) {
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

    /** The key a client-supplied idempotency reference is tracked under: the principal's namespace, for
     *  the same reason as {@link #approvalNamespaceKey}. */
    static String clientActionRefKey(String principalIdOrNull, String clientActionRef) {
        String principal = principalIdOrNull == null ? "UNKNOWN_PRINCIPAL"
                : InvariantVerifier.normalizeId(principalIdOrNull);
        return principal + "|" + InvariantVerifier.normalizeId(clientActionRef);
    }

    public synchronized ActaRecord ingest(ActionEventRequest request) {
        Mandate mandateOrNull = mandateRegistry.findVersion(request.mandateId(), request.mandateVersion()).orElse(null);

        // ---- Refusals, ALL of them BEFORE any ledger mutation or day-bucket increment. ----
        // Witness mode still never refuses an action because a RULE would fail; these refuse inputs that
        // are not a well-formed action at all. Until 2026-09-17 20:25 a null currency reached
        // LedgerBook.post, mutated two account balances under an account id containing the literal
        // "null", and only then threw - leaving the ledger changed and no acta to show for it.
        requirePresent("currency", request.currency());
        requirePresent("counterpartyId", request.counterpartyId());
        requirePresent("actionType", request.actionType());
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
        if (clientActionRef != null) {
            String existing = actaIdByClientActionRef.get(clientActionRefKey(principalIdOrNull, clientActionRef));
            if (existing != null) {
                // Return the ORIGINAL acta, byte for byte. No ledger post, no day-bucket increment, no new
                // chain link - the second request witnessed nothing new.
                return byId.get(existing);
            }
        }

        // receivedAt: the notary's OWN clock, captured ONCE and used as the embedded notaryTimestamp, as
        // the authoritative input to the per-day cadence bucket, as the TIMESTAMP_SKEW reference, and
        // (since 2026-09-17, MR-3) as the instant the mandate validity window is evaluated at -- never
        // derived from anything the caller supplied. Whole seconds since the v3 bump (PRIVACY-DESIGN A4);
        // the SAME value is embedded in the acta and used for every rule, so stored == hashed == evaluated.
        Instant receivedAt = ActaCanonical.toNotarySecond(Instant.now());
        Instant occurredAt = request.occurredAt() != null ? request.occurredAt() : receivedAt;

        ActionEventCore event = new ActionEventCore(request.actionType(), request.counterpartyId(),
                request.amountMinor(), request.currency(), request.railReference(), request.agentIntentHash(), occurredAt);

        RailConfirmation railConfirmation = request.railConfirmation() == null ? null
                : new RailConfirmation(request.railConfirmation().railTransactionId(), request.railConfirmation().amountMinor(),
                        request.railConfirmation().currency(), request.railConfirmation().counterpartyId());
        HumanApproval approval = request.humanApproval() == null ? null
                : new HumanApproval(request.humanApproval().approvalId(), request.humanApproval().approverId(),
                        request.humanApproval().approvedAt(), request.humanApproval().validUntil(),
                        request.humanApproval().mandateId(), request.humanApproval().mandateVersion(),
                        request.humanApproval().counterpartyId(), request.humanApproval().amountMinor(),
                        request.humanApproval().currency());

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
                clientActionRef);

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
        if (clientActionRef != null) {
            actaIdByClientActionRef.putIfAbsent(clientActionRefKey(principalIdOrNull, clientActionRef), actaId);
        }

        actas.add(acta);
        byId.put(actaId, acta);
        return acta;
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
