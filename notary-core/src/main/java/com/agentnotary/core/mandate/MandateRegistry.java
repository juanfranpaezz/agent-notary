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
import java.security.SecureRandom;
import java.util.HexFormat;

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
 * passed 5 out of 5 runs under the superseded version. The prior version was therefore closed at
 * {@code amendedAt.minusNanos(1)}, and {@code InvariantVerifier.mandateRespected} compares with
 * {@code !isBefore} (exclusive upper edge). The third and largest edge - a client simply BACKDATING
 * {@code occurredAt} by an hour - is closed in {@code InvariantVerifier} by evaluating the window
 * against the notary's own {@code receivedAt} instead.
 *
 * <p><b>CORRECTED 2026-09-17 20:25 (open item O7, attack N5).</b> The {@code amendedAt.minusNanos(1)}
 * close-out was a kludge that fixed one edge and opened two others, both measured: {@code amend} always
 * closed the prior version at the amendment instant but took the NEW version's {@code validFrom} from the
 * caller, so a BACKDATED {@code validFrom} made the two windows OVERLAP by up to 86,399 s (two versions
 * with different limits both valid at once), and a FORWARD-DATED one left a DEAD WINDOW in which no
 * version authorised anything and every payment failed {@code MANDATE_NOT_YET_VALID}. MANDATE-LANGUAGE-v0
 * section 5 says "the old version's valid_until is set to the new version's valid_from at amendment time
 * - versions never overlap in validity", and that is now literally what happens:
 *
 * <ul>
 *   <li>the prior version is closed at the NEW version's {@code validFrom} (still only ever TIGHTENING:
 *       if its own {@code validUntil} was already earlier, it is left exactly as it was);</li>
 *   <li>a {@code validFrom} EARLIER than the amendment instant is REFUSED
 *       ({@code MANDATE_AMENDMENT_BACKDATED}), because closing the prior version at a past instant would
 *       retroactively un-authorise actions it legitimately authorised, and would produce a version whose
 *       {@code validUntil} precedes its own {@code validFrom};</li>
 *   <li>{@code validFrom == null} means "effective at the amendment instant", which is the only
 *       race-free way for a caller to say "now" - and it removes the 1 ns kludge, because v1 then closes
 *       exactly where v2 opens, with no gap and no overlap.</li>
 * </ul>
 */
public final class MandateRegistry {

    private final Map<String, List<Mandate>> versionsById = new ConcurrentHashMap<>();
    /**
     * <b>Round 5 (2026-09-25, S65b): mandate ids are OPAQUE.</b> Each id is 128 random bits from {@link SecureRandom},
     * rendered {@code mandate-<32 lowercase hex>}. Until round 4 they came from ONE global counter ({@code mandate-1},
     * {@code mandate-2}, ... shared by every principal), so the id a caller received told it how many ids had been
     * issued to everybody (an upper bound on registrations) and made every lower id guessable; the equal-404 rule hid
     * whether a guess existed, but not the count. A random id reveals neither: a guess hits a registered id with
     * probability 2^-128. No stored data migrates - the store is in-memory (README "Limits"), so no id exists on disk in
     * the old shape. On the wire the field is still a string with the {@code mandate-} prefix and the schemas put no
     * pattern on it; only a client that PARSED the number would notice (none in this repo: the SDK and both demo
     * scripts read the id back opaquely). Tested by {@code MandateRegistryOpaqueIdTest}.
     */
    public static final String MANDATE_ID_PREFIX = "mandate-";
    private static final int MANDATE_ID_RANDOM_BYTES = 16;

    /** Registration refusal code for a malformed N5 rolling window (four-controls Run 2, dec-189). Input
     *  validation of the mandate, NOT a refusal of any payment: witness mode is untouched. */
    public static final String MANDATE_ROLLING_WINDOW_INVALID = "MANDATE_ROLLING_WINDOW_INVALID";

    /** Longest rolling window a mandate may declare: 31 days, in seconds. It also bounds how long the
     *  notary keeps per-action window entries in memory. */
    public static final long ROLLING_WINDOW_MAX_SECONDS = 2_678_400L;

    /**
     * N5 registration check (four-controls Run 2). All three rolling-window fields absent = control off.
     * Otherwise refused with {@link #MANDATE_ROLLING_WINDOW_INVALID}: a window without any cap, a cap
     * without a window, any value at or below zero, or a window longer than
     * {@link #ROLLING_WINDOW_MAX_SECONDS}.
     */
    static void requireValidRollingWindow(MandateRequest request) {
        Long seconds = request.rollingWindowSeconds();
        Long maxMinor = request.rollingWindowMaxMinor();
        Integer maxCount = request.rollingWindowMaxCount();
        if (seconds == null && maxMinor == null && maxCount == null) {
            return;
        }
        String problem = null;
        if (seconds == null) {
            problem = "a rolling-window cap is set but rollingWindowSeconds is absent";
        } else if (maxMinor == null && maxCount == null) {
            problem = "rollingWindowSeconds is set but neither rollingWindowMaxMinor nor rollingWindowMaxCount is";
        } else if (seconds <= 0 || (maxMinor != null && maxMinor <= 0) || (maxCount != null && maxCount <= 0)) {
            problem = "every rolling-window value must be positive (seconds " + seconds + ", maxMinor " + maxMinor
                    + ", maxCount " + maxCount + ")";
        } else if (seconds > ROLLING_WINDOW_MAX_SECONDS) {
            problem = "rollingWindowSeconds " + seconds + " exceeds the maximum " + ROLLING_WINDOW_MAX_SECONDS
                    + " (31 days)";
        }
        if (problem != null) {
            throw new IllegalArgumentException(MANDATE_ROLLING_WINDOW_INVALID + ": " + problem
                    + ". Nothing was registered.");
        }
    }

    /** Registration refusal code for a malformed N1 calendar-month cap zone (four-controls Run 3, dec-189): a
     *  month cap without {@code capTimeZone}, a zone {@link java.time.ZoneId#of} cannot parse, or a zone with
     *  no month cap. Input validation of the mandate, NOT a refusal of any payment: witness mode is untouched. */
    public static final String MANDATE_CAP_TIMEZONE_INVALID = "MANDATE_CAP_TIMEZONE_INVALID";

    /** Registration refusal code for an N1 month cap at or below zero (four-controls Run 3). Not named in the
     *  plan manifest; added in-run to mirror Run 2's refusal of a non-positive rolling-window cap. */
    public static final String MANDATE_PER_MONTH_MAX_INVALID = "MANDATE_PER_MONTH_MAX_INVALID";

    /**
     * N1 registration check (four-controls Run 3). {@code perMonthMaxMinor} and {@code capTimeZone} both
     * absent = control off. Otherwise both must be present, the zone must parse with
     * {@link java.time.ZoneId#of} ({@link #MANDATE_CAP_TIMEZONE_INVALID}), and the cap must be positive
     * ({@link #MANDATE_PER_MONTH_MAX_INVALID}).
     */
    /** Registration refusal code for a malformed N6 per-counterparty cap (four-controls Run 4, dec-189): a cap
     *  at or below zero or without a period; a period or rolling seconds without a cap; a period other than
     *  CALENDAR_MONTH / ROLLING; CALENDAR_MONTH without a parseable capTimeZone or with rolling seconds;
     *  ROLLING without seconds, or with seconds at or below zero or above {@link #ROLLING_WINDOW_MAX_SECONDS}.
     *  Input validation of the mandate, NOT a refusal of any payment: witness mode is untouched. */
    public static final String MANDATE_COUNTERPARTY_CAP_INVALID = "MANDATE_COUNTERPARTY_CAP_INVALID";

    /**
     * N6 registration check (four-controls Run 4). All three N6 fields absent = control off. Otherwise the cap
     * must be positive and the period explicit (the paper: the mandate says whether the period is calendar or
     * rolling), each malformation refused with {@link #MANDATE_COUNTERPARTY_CAP_INVALID}.
     */
    static void requireValidCounterpartyCap(MandateRequest request) {
        Long maxMinor = request.perCounterpartyMaxMinor();
        String period = request.perCounterpartyPeriod();
        Long seconds = request.perCounterpartyRollingSeconds();
        if (maxMinor == null && period == null && seconds == null) {
            return;
        }
        String problem = null;
        if (maxMinor == null) {
            problem = "perCounterpartyPeriod or perCounterpartyRollingSeconds is set but perCounterpartyMaxMinor is "
                    + "absent";
        } else if (maxMinor <= 0) {
            problem = "perCounterpartyMaxMinor must be positive (got " + maxMinor + ")";
        } else if (period == null) {
            problem = "perCounterpartyPeriod is absent; the mandate must say explicitly whether the period is "
                    + com.agentnotary.core.model.MandateSnapshot.PER_COUNTERPARTY_PERIOD_CALENDAR_MONTH + " or " + com.agentnotary.core.model.MandateSnapshot.PER_COUNTERPARTY_PERIOD_ROLLING;
        } else if (com.agentnotary.core.model.MandateSnapshot.PER_COUNTERPARTY_PERIOD_CALENDAR_MONTH.equals(period)) {
            if (seconds != null) {
                problem = "perCounterpartyRollingSeconds is set but perCounterpartyPeriod is CALENDAR_MONTH";
            } else if (request.capTimeZone() == null) {
                problem = "perCounterpartyPeriod CALENDAR_MONTH needs capTimeZone (the zone the month is read in)";
            } else {
                try {
                    java.time.ZoneId.of(request.capTimeZone());
                } catch (java.time.DateTimeException e) {
                    problem = "capTimeZone is not a time-zone id java.time.ZoneId accepts (for example "
                            + "America/Argentina/Buenos_Aires or UTC)";
                }
            }
        } else if (com.agentnotary.core.model.MandateSnapshot.PER_COUNTERPARTY_PERIOD_ROLLING.equals(period)) {
            if (seconds == null) {
                problem = "perCounterpartyPeriod ROLLING needs perCounterpartyRollingSeconds";
            } else if (seconds <= 0) {
                problem = "perCounterpartyRollingSeconds must be positive (got " + seconds + ")";
            } else if (seconds > ROLLING_WINDOW_MAX_SECONDS) {
                problem = "perCounterpartyRollingSeconds " + seconds + " exceeds the maximum "
                        + ROLLING_WINDOW_MAX_SECONDS + " (31 days)";
            }
        } else {
            problem = "perCounterpartyPeriod must be CALENDAR_MONTH or ROLLING (got " + period + ")";
        }
        if (problem != null) {
            throw new IllegalArgumentException(MANDATE_COUNTERPARTY_CAP_INVALID + ": " + problem
                    + ". Nothing was registered.");
        }
    }

    static void requireValidMonthCap(MandateRequest request) {
        Long maxMinor = request.perMonthMaxMinor();
        String zone = request.capTimeZone();
        if (maxMinor == null && zone == null) {
            return;
        }
        if (zone == null) {
            throw new IllegalArgumentException(MANDATE_CAP_TIMEZONE_INVALID + ": perMonthMaxMinor is set but "
                    + "capTimeZone is absent; a calendar month needs a declared time zone. Nothing was registered.");
        }
        try {
            java.time.ZoneId.of(zone);
        } catch (java.time.DateTimeException e) {
            throw new IllegalArgumentException(MANDATE_CAP_TIMEZONE_INVALID + ": capTimeZone is not a time-zone "
                    + "id java.time.ZoneId accepts (for example America/Argentina/Buenos_Aires or UTC). "
                    + "Nothing was registered.");
        }
        if (maxMinor == null) {
            if (com.agentnotary.core.model.MandateSnapshot.PER_COUNTERPARTY_PERIOD_CALENDAR_MONTH.equals(request.perCounterpartyPeriod())) {
                return;   // Run 4: the zone serves a CALENDAR_MONTH per-counterparty cap (N6) on its own
            }
            throw new IllegalArgumentException(MANDATE_CAP_TIMEZONE_INVALID + ": capTimeZone is set but "
                    + "perMonthMaxMinor is absent; a zone without a calendar cap does nothing. Nothing was registered.");
        }
        if (maxMinor <= 0) {
            throw new IllegalArgumentException(MANDATE_PER_MONTH_MAX_INVALID + ": perMonthMaxMinor must be "
                    + "positive (got " + maxMinor + "). Nothing was registered.");
        }
    }
    private final SecureRandom random = new SecureRandom();

    /** Registers a brand-new mandate, version 1. A {@code null} {@code validFrom} means "effective at the
     *  registration instant". */
    public synchronized Mandate register(MandateRequest request) {
        requireValidRollingWindow(request);
        requireValidCounterpartyCap(request);
        requireValidMonthCap(request);
        String mandateId = newOpaqueId();
        Instant registeredAt = Instant.now();
        Instant validFrom = request.validFrom() != null ? request.validFrom() : registeredAt;
        Mandate mandate = new Mandate(mandateId, 1, null, request.principalId(), request.agentId(),
                validFrom, request.validUntil(), request.perTransactionMaxMinor(), request.perDayMaxMinor(),
                copyOf(request.allowedCurrencies()), copyOf(request.counterpartyAllowList()),
                copyOf(request.counterpartyDenyList()), request.approvalRequiredThresholdMinor(),
                copyOf(request.approverAllowList()), request.openingBalanceMinor(), registeredAt, request.newCounterpartyRequiresApproval(),
                request.rollingWindowSeconds(), request.rollingWindowMaxMinor(), request.rollingWindowMaxCount(),
                request.perMonthMaxMinor(), request.capTimeZone(), request.perCounterpartyMaxMinor(),
                request.perCounterpartyPeriod(), request.perCounterpartyRollingSeconds());
        versionsById.put(mandateId, new CopyOnWriteArrayList<>(List.of(mandate)));
        return mandate;
    }

    /**
     * Amends an existing mandate: closes the current version at the new version's {@code validFrom} (see
     * class javadoc) and creates version N+1 linked to N.
     *
     * @throws NoSuchElementException   when {@code mandateId} is not registered.
     * @throws IllegalArgumentException {@code MANDATE_AMENDMENT_BACKDATED}, when the request's
     *         {@code validFrom} is before the amendment instant. Refusing is the point: a silent
     *         acceptance is what produced the measured 86,399 s window overlap.
     */
    public synchronized Mandate amend(String mandateId, MandateRequest request) {
        List<Mandate> versions = versionsById.get(mandateId);
        if (versions == null || versions.isEmpty()) {
            throw new NoSuchElementException("No mandate registered with id " + mandateId);
        }
        requireValidRollingWindow(request);
        requireValidCounterpartyCap(request);
        requireValidMonthCap(request);
        int previousIndex = versions.size() - 1;
        Mandate previous = versions.get(previousIndex);
        Instant amendedAt = Instant.now();
        Instant newValidFrom = request.validFrom() != null ? request.validFrom() : amendedAt;
        if (newValidFrom.isBefore(amendedAt)) {
            throw new IllegalArgumentException("MANDATE_AMENDMENT_BACKDATED: the new version's validFrom "
                    + newValidFrom + " is before the amendment instant " + amendedAt + ". A backdated "
                    + "amendment would either overlap the version it supersedes or retroactively "
                    + "un-authorise actions that version legitimately authorised. Pass validFrom = null "
                    + "for 'effective now', or an instant at or after the amendment.");
        }
        // O7: the superseded version closes EXACTLY where the new one opens - no overlap, no dead window,
        // and no 1 ns kludge. Still only ever TIGHTENS.
        Instant closedValidUntil = newValidFrom.isBefore(previous.validUntil()) ? newValidFrom : previous.validUntil();
        Mandate closedPrevious = new Mandate(previous.mandateId(), previous.version(), previous.previousVersion(),
                previous.principalId(), previous.agentId(), previous.validFrom(), closedValidUntil,
                previous.perTransactionMaxMinor(), previous.perDayMaxMinor(), previous.allowedCurrencies(),
                previous.counterpartyAllowList(), previous.counterpartyDenyList(),
                previous.approvalRequiredThresholdMinor(), previous.approverAllowList(),
                previous.openingBalanceMinor(), previous.createdAt(), previous.newCounterpartyRequiresApproval(),
                previous.rollingWindowSeconds(), previous.rollingWindowMaxMinor(), previous.rollingWindowMaxCount(),
                previous.perMonthMaxMinor(), previous.capTimeZone(), previous.perCounterpartyMaxMinor(),
                previous.perCounterpartyPeriod(), previous.perCounterpartyRollingSeconds());
        versions.set(previousIndex, closedPrevious);

        Mandate next = new Mandate(mandateId, previous.version() + 1, previous.version(), request.principalId(),
                request.agentId(), newValidFrom, request.validUntil(), request.perTransactionMaxMinor(),
                request.perDayMaxMinor(), copyOf(request.allowedCurrencies()),
                copyOf(request.counterpartyAllowList()), copyOf(request.counterpartyDenyList()),
                request.approvalRequiredThresholdMinor(), copyOf(request.approverAllowList()),
                request.openingBalanceMinor(), amendedAt, request.newCounterpartyRequiresApproval(),
                request.rollingWindowSeconds(), request.rollingWindowMaxMinor(), request.rollingWindowMaxCount(),
                request.perMonthMaxMinor(), request.capTimeZone(), request.perCounterpartyMaxMinor(),
                request.perCounterpartyPeriod(), request.perCounterpartyRollingSeconds());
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

    /** Number of mandate ids registered (every version of one id counts once). Round 5: with opaque ids the id no
     *  longer reveals a count, so this is the observable the tests use to show a refused request registered NOTHING. */
    public int registeredCount() {
        return versionsById.size();
    }

    private String newOpaqueId() {
        byte[] bytes = new byte[MANDATE_ID_RANDOM_BYTES];
        random.nextBytes(bytes);
        return MANDATE_ID_PREFIX + HexFormat.of().formatHex(bytes);
    }

    private static Set<String> copyOf(java.util.Collection<String> c) {
        return c == null ? Set.of() : Set.copyOf(c);
    }
}
