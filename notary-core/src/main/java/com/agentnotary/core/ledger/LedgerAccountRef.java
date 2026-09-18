package com.agentnotary.core.ledger;

/**
 * A ledger account identity as THREE NAMED FIELDS instead of one opaque joined string
 * (PRIVACY-DESIGN-v0 change A5 / ACTION A6, acta format v3).
 *
 * <p><b>Why this exists.</b> Until v2 the acta carried
 * {@code "debitAccountId":"principal:acme-corp:USD"} and
 * {@code "creditAccountId":"counterparty:vendor-c:USD"} - single strings built in
 * {@code ActaStore.principalAccountKey}. The privacy review (finding P-1) measured the consequence: the
 * acta has no {@code principalId} key at all, yet it carries the principal's identity in plain text as
 * a SUBSTRING, so the AC-17 published-head check - a key-name deny-list
 * ({@code grep -c -E "counterpartyId|principalId|amountMinor|currency"}) - returns 0 on an artefact
 * that contains the literal {@code principal:acme-corp:USD}. A detector that cannot see the leak it
 * exists to catch is worse than no detector.
 *
 * <p>With the identity in a NAMED field, a privacy check can enumerate the keys of the artefact it is
 * about to publish (an allow-list, not a deny-list), and Phase 1 can swap {@link #idRef()} for a salted
 * commitment without a fourth format bump.
 *
 * @param scope   {@code principal} or {@code counterparty} - which side of the posting this is.
 * @param idRef   the NORMALISED identifier of that party (see
 *                {@code InvariantVerifier.normalizeId}). Named {@code idRef}, not {@code id}, because
 *                Phase 1 replaces the value with a salted commitment and the field name must survive.
 * @param currency the ISO currency code the account is denominated in.
 */
public record LedgerAccountRef(String scope, String idRef, String currency) {

    public static final String SCOPE_PRINCIPAL = "principal";
    public static final String SCOPE_COUNTERPARTY = "counterparty";

    public static LedgerAccountRef principal(String normalisedIdRef, String currency) {
        return new LedgerAccountRef(SCOPE_PRINCIPAL, normalisedIdRef, currency);
    }

    public static LedgerAccountRef counterparty(String normalisedIdRef, String currency) {
        return new LedgerAccountRef(SCOPE_COUNTERPARTY, normalisedIdRef, currency);
    }

    /**
     * Parses the legacy {@code scope:idRef:currency} composed form. Kept ONLY so fixtures and callers
     * that still speak the v2 string can be carried across the bump in one place instead of thirty; the
     * ledger's own key is still this string, so the parse is exact and round-trips
     * ({@code parse(x).accountId().equals(x)} for any 3-part value).
     *
     * @throws IllegalArgumentException when the value is not exactly three colon-separated parts, so a
     *         malformed id fails loudly here rather than producing a silently wrong identity.
     */
    public static LedgerAccountRef parse(String composedAccountId) {
        if (composedAccountId == null) {
            throw new IllegalArgumentException("A ledger account id must not be null");
        }
        String[] parts = composedAccountId.split(":", -1);
        if (parts.length != 3) {
            throw new IllegalArgumentException("A ledger account id must be exactly scope:idRef:currency, got: "
                    + composedAccountId);
        }
        return new LedgerAccountRef(parts[0], parts[1], parts[2]);
    }

    /** The composed string form, which remains the LedgerBook's map key and the acta's displayed
     *  {@code debitAccountId} / {@code creditAccountId}. */
    public String accountId() {
        return scope + ":" + idRef + ":" + currency;
    }
}
