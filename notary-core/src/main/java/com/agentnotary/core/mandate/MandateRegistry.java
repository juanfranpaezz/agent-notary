package com.agentnotary.core.mandate;

import com.agentnotary.core.model.Mandate;
import com.agentnotary.core.model.MandateRequest;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;

/**
 * In-memory mandate store (beta-1: no persistence, see README "Limits").
 *
 * <p>FIXED 2026-09-15 (adversarial review, defect MR-3): {@link #amend} now CLOSES the version it
 * supersedes by tightening its {@code validUntil} to the amendment instant (never loosening it — if the
 * old version's original {@code validUntil} was already earlier, it is left alone). Before this fix, a
 * superseded version stayed open-ended: an action referencing it (by its old, still-cached id+version)
 * would keep passing {@code MANDATE_RESPECTED} indefinitely after being superseded. This means a
 * version's {@code validUntil} field is the ONE field {@code amend} may rewrite on the prior version;
 * every other field of a version is immutable once registered.
 *
 * <p><b>HARDENED 2026-09-17 (independent verification, finding B).</b> MR-3 was reported closed and was
 * not. Closing the old version AT the amendment instant left two exploitable edges, both measured on
 * beta-1: an action stamped exactly at the amendment instant passed (the comparison was strict
 * {@code isAfter}), and - because {@code Instant.now()} has about 1 ms effective granularity on this
 * machine, so an amend and an ingest inside one tick carry the IDENTICAL instant - a same-tick race
 * passed 5 out of 5 runs under the superseded version. The prior version is therefore now closed at
 * {@code amendedAt.minusNanos(1)}, and {@code InvariantVerifier.mandateRespected} compares with
 * {@code !isBefore} (exclusive upper edge). The third and largest edge - a client simply BACKDATING
 * {@code occurredAt} by an hour - is closed in {@code InvariantVerifier} by evaluating the window
 * against the notary's own {@code receivedAt} instead.
 */
public final class MandateRegistry {

    private final Map<String, List<Mandate>> versionsById = new ConcurrentHashMap<>();
    private final AtomicLong idSeq = new AtomicLong(1);

    /** Registers a brand-new mandate, version 1. */
    public synchronized Mandate register(MandateRequest request) {
        String mandateId = "mandate-" + idSeq.getAndIncrement();
        Mandate mandate = new Mandate(mandateId, 1, null, request.principalId(), request.agentId(),
                request.validFrom(), request.validUntil(), request.perTransactionMaxMinor(), request.perDayMaxMinor(),
                copyOf(request.allowedCurrencies()), copyOf(request.counterpartyAllowList()),
                copyOf(request.counterpartyDenyList()), request.approvalRequiredThresholdMinor(),
                request.openingBalanceMinor(), Instant.now());
        versionsById.put(mandateId, new CopyOnWriteArrayList<>(List.of(mandate)));
        return mandate;
    }

    /** Amends an existing mandate: closes the current version (see class javadoc) and creates version
     *  N+1 linked to N. */
    public synchronized Mandate amend(String mandateId, MandateRequest request) {
        List<Mandate> versions = versionsById.get(mandateId);
        if (versions == null || versions.isEmpty()) {
            throw new NoSuchElementException("No mandate registered with id " + mandateId);
        }
        int previousIndex = versions.size() - 1;
        Mandate previous = versions.get(previousIndex);
        Instant amendedAt = Instant.now();
        // MR-3, second pass: close the superseded version one nanosecond BEFORE the amendment instant,
        // so an action landing in the SAME clock tick as the amendment (identical Instant on a ~1 ms
        // granularity clock) is already outside the old version's window. Still only ever TIGHTENS: if
        // the old version's own validUntil was already earlier, it is left exactly as it was.
        Instant closeAt = amendedAt.minusNanos(1);
        Instant closedValidUntil = closeAt.isBefore(previous.validUntil()) ? closeAt : previous.validUntil();
        Mandate closedPrevious = new Mandate(previous.mandateId(), previous.version(), previous.previousVersion(),
                previous.principalId(), previous.agentId(), previous.validFrom(), closedValidUntil,
                previous.perTransactionMaxMinor(), previous.perDayMaxMinor(), previous.allowedCurrencies(),
                previous.counterpartyAllowList(), previous.counterpartyDenyList(),
                previous.approvalRequiredThresholdMinor(), previous.openingBalanceMinor(), previous.createdAt());
        versions.set(previousIndex, closedPrevious);

        Mandate next = new Mandate(mandateId, previous.version() + 1, previous.version(), request.principalId(),
                request.agentId(), request.validFrom(), request.validUntil(), request.perTransactionMaxMinor(),
                request.perDayMaxMinor(), copyOf(request.allowedCurrencies()),
                copyOf(request.counterpartyAllowList()), copyOf(request.counterpartyDenyList()),
                request.approvalRequiredThresholdMinor(), request.openingBalanceMinor(), amendedAt);
        versions.add(next);
        return next;
    }

    public Optional<Mandate> findVersion(String mandateId, int version) {
        List<Mandate> versions = versionsById.get(mandateId);
        if (versions == null) {
            return Optional.empty();
        }
        return versions.stream().filter(m -> m.version() == version).findFirst();
    }

    public Optional<Mandate> latest(String mandateId) {
        List<Mandate> versions = versionsById.get(mandateId);
        if (versions == null || versions.isEmpty()) {
            return Optional.empty();
        }
        return Optional.of(versions.get(versions.size() - 1));
    }

    public List<Mandate> allVersions(String mandateId) {
        List<Mandate> versions = versionsById.get(mandateId);
        return versions == null ? List.of() : List.copyOf(versions);
    }

    private static Set<String> copyOf(java.util.Collection<String> c) {
        return c == null ? Set.of() : Set.copyOf(c);
    }
}
