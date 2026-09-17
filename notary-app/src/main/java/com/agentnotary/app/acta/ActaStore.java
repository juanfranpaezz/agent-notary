package com.agentnotary.app.acta;

import com.agentnotary.app.ingest.ActionEventRequest;
import com.agentnotary.app.keys.NotaryKeyManager;
import com.agentnotary.core.acta.ActaBuilder;
import com.agentnotary.core.acta.ActaCanonical;
import com.agentnotary.core.acta.ActaRecord;
import com.agentnotary.core.chain.ChainAuditor;
import com.agentnotary.core.ledger.LedgerBook;
import com.agentnotary.core.ledger.LedgerEffect;
import com.agentnotary.core.mandate.MandateRegistry;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.HumanApproval;
import com.agentnotary.core.model.Mandate;
import com.agentnotary.core.model.RailConfirmation;
import com.agentnotary.core.sign.NotarySigner;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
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
 * whole {@link #ingest} method is {@code synchronized}) — see README "Limits" for what Phase 1 changes.
 *
 * <p>Witness-mode design choice (ACTA-SPEC-v0.md section 6): {@code ingest} NEVER refuses an action
 * because a rule would fail. The ledger records what happened; the acta's verdicts say whether it was
 * allowed to happen. Blocking BEFORE the rail acts is gate mode (Phase 3), out of scope for beta-1.
 *
 * <p>FIXED 2026-09-15 (adversarial review):
 * <b>MR-1</b> — the per-day cadence bucket is now keyed by {@code receivedAt} (this store's OWN clock
 * reading, an in-process {@link Instant#now()}), never by the client-controlled {@code occurredAt}; the
 * bucket boundary is UTC (an {@link Instant} has no timezone — {@link ChronoUnit#DAYS} truncation on
 * an Instant floors to UTC midnight by construction). <b>OD-2</b> — a non-positive {@code amountMinor}
 * never reaches {@link LedgerBook#post}; the acta is still emitted, failing {@code MANDATE_RESPECTED}
 * with {@code INVALID_AMOUNT}. <b>CC-6</b> — the previous hash used for a new record is now derived
 * FRESH from the authoritative {@code actas} list on every ingest, not from a separately-tracked cache
 * field that could in principle drift from it.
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

    public synchronized ActaRecord ingest(ActionEventRequest request) {
        Mandate mandateOrNull = mandateRegistry.findVersion(request.mandateId(), request.mandateVersion()).orElse(null);
        // receivedAt: the notary's OWN clock, captured ONCE and used both as the embedded notaryTimestamp
        // and as the authoritative input to the per-day cadence bucket and the TIMESTAMP_SKEW check
        // (MR-1/MR-2 fix) -- never derived from anything the caller supplied.
        Instant receivedAt = Instant.now();
        Instant occurredAt = request.occurredAt() != null ? request.occurredAt() : receivedAt;

        ActionEventCore event = new ActionEventCore(request.actionType(), request.counterpartyId(),
                request.amountMinor(), request.currency(), request.railReference(), request.agentIntentHash(), occurredAt);

        RailConfirmation railConfirmation = request.railConfirmation() == null ? null
                : new RailConfirmation(request.railConfirmation().railTransactionId(), request.railConfirmation().amountMinor(),
                        request.railConfirmation().currency(), request.railConfirmation().counterpartyId());
        HumanApproval approval = request.humanApproval() == null ? null
                : new HumanApproval(request.humanApproval().approverId(), request.humanApproval().approvedAt(),
                        request.humanApproval().validUntil(), request.humanApproval().mandateId(),
                        request.humanApproval().mandateVersion(), request.humanApproval().counterpartyId(),
                        request.humanApproval().amountMinor(), request.humanApproval().currency());

        LedgerEffect ledgerEffect;
        long cumulativeDayTotal;
        if (mandateOrNull != null) {
            String debitAccount = "principal:" + mandateOrNull.principalId() + ":" + event.currency();
            String creditAccount = "counterparty:" + event.counterpartyId() + ":" + event.currency();
            ledgerBook.openIfAbsent(debitAccount, mandateOrNull.openingBalanceMinor());
            ledgerBook.openIfAbsent(creditAccount, 0L);

            // UTC day bucket, keyed by the notary's OWN receive time (MR-1 fix), never the client-
            // controlled occurredAt -- otherwise a client could evade the per-day limit by declaring
            // different "days" for actions that really happened seconds apart.
            String dayKey = mandateOrNull.principalId() + "|" + receivedAt.truncatedTo(ChronoUnit.DAYS);

            if (event.amountMinor() > 0) {
                boolean isRefund = "refund".equalsIgnoreCase(event.actionType());
                ledgerEffect = isRefund
                        ? ledgerBook.post(creditAccount, debitAccount, event.amountMinor(), event.currency(), occurredAt)
                        : ledgerBook.post(debitAccount, creditAccount, event.amountMinor(), event.currency(), occurredAt);
                cumulativeDayTotal = dayTotalsMinor.merge(dayKey, event.amountMinor(), Long::sum);
            } else {
                // OD-2 fix: a non-positive amount never reaches the ledger (it would otherwise flip
                // which leg loses money -- see InvariantVerifier.noOverdraft's OD-1 fix javadoc). The
                // acta is still emitted; MANDATE_RESPECTED fails it with INVALID_AMOUNT. The reported
                // ledger effect reflects NO real movement (current balances, unchanged), and the day
                // total is read without being mutated by an amount we are refusing to post.
                long debitBalance = ledgerBook.balanceOf(debitAccount);
                long creditBalance = ledgerBook.balanceOf(creditAccount);
                ledgerEffect = new LedgerEffect(debitAccount, creditAccount, debitBalance, debitBalance,
                        creditBalance, creditBalance);
                cumulativeDayTotal = dayTotalsMinor.getOrDefault(dayKey, 0L);
            }
        } else {
            // Mandate reference is unknown: we do NOT attribute a real money movement to an unidentified
            // principal. The acta still records the attempt and fails MANDATE_RESPECTED with
            // MANDATE_VERSION_UNKNOWN; the ledger is left untouched (a zero-movement effect keeps the
            // other five invariants well-defined without inventing a fictitious posting).
            ledgerEffect = new LedgerEffect("principal:UNKNOWN:" + event.currency(),
                    "counterparty:" + event.counterpartyId() + ":" + event.currency(), 0L, 0L, 0L, 0L);
            cumulativeDayTotal = Math.max(event.amountMinor(), 0L);
        }

        String actaId = "acta-" + UUID.randomUUID();
        long seq = chainSeq.incrementAndGet();
        String previousHash = currentChainHead();

        ActaRecord acta = ActaBuilder.build(actaId, receivedAt, request.railTimestamp(),
                mandateOrNull != null ? mandateOrNull.snapshot() : null, event, railConfirmation, approval,
                cumulativeDayTotal, ledgerEffect, maxTimestampSkewSeconds, previousHash, seq, signer);

        actas.add(acta);
        byId.put(actaId, acta);
        return acta;
    }

    public Optional<ActaRecord> find(String actaId) {
        return Optional.ofNullable(byId.get(actaId));
    }

    public List<ActaRecord> all() {
        return List.copyOf(actas);
    }

    public ChainAuditor.AuditResult auditChain() {
        return ChainAuditor.audit(all());
    }
}
