package com.agentnotary.core.verifier;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The outcome of one deterministic invariant check: which rule, PASS or FAIL, the machine-readable
 * CODE, and the human-readable detail.
 *
 * <p><b>SPLIT 2026-09-17 (PRIVACY-DESIGN-v0 change A3 / ACTION A4, acta format v3).</b> Beta-1 and the
 * v2 format carried ONE free-text {@code detail} field that mixed the two: the demo acta contained
 * {@code "PER_TRANSACTION_MAX_EXCEEDED: amount 15000 > limit 10000"}, and {@code InvariantVerifier}
 * emits {@code COUNTERPARTY_DENIED: <counterparty id>} and
 * {@code COUNTERPARTY_NOT_ALLOWLISTED: <id> not in <the whole allow list>}. Because the sealed hash was
 * computed over the verdict TEXT, proving an acta's membership in a published chain head required
 * handing over the amounts and counterparty ids of every later acta, and an attestation report could
 * not name a broken rule without printing the amount that broke it.
 *
 * <ul>
 *   <li>{@link #code()} is a FIXED TOKEN and carries NO values. It matches {@link #CODE_PATTERN}
 *       ({@code ^[A-Z][A-Z0-9_]*$}) and is what an attestation report, a dashboard or an SDK should
 *       read.</li>
 *   <li>{@link #detail()} is the free text WITH the numbers, for a human reading one acta. It keeps its
 *       historical shape ({@code "CODE: free text"} for a failure) so every existing consumer and every
 *       existing assertion still sees the same string.</li>
 * </ul>
 *
 * <p>Both are inside the signed canonical verdict string, so neither can be edited on a stored acta.
 */
public record Verdict(String rule, boolean pass, String code, String detail) {

    /** Every verdict code must match this: uppercase token, no spaces, no free-text values. */
    public static final Pattern CODE_PATTERN = Pattern.compile("^[A-Z][A-Z0-9_]*$");

    /** The code carried by a PASS produced through the two-argument convenience factory. */
    public static final String CODE_OK = "OK";

    /** The code carried by a FAIL whose detail does not lead with a recognisable token. */
    public static final String CODE_FAILED = "FAILED";

    private static final Pattern LEADING_TOKEN = Pattern.compile("^([A-Z][A-Z0-9_]*):.*", Pattern.DOTALL);

    public Verdict {
        if (code == null || !CODE_PATTERN.matcher(code).matches()) {
            throw new IllegalArgumentException("A verdict code must be a fixed, value-free token matching "
                    + CODE_PATTERN.pattern() + ", got: " + code);
        }
    }

    public static Verdict pass(String rule, String code, String detail) {
        return new Verdict(rule, true, code, detail);
    }

    public static Verdict fail(String rule, String code, String detail) {
        return new Verdict(rule, false, code, detail);
    }

    /**
     * Convenience factory that DERIVES the code from the detail's leading {@code TOKEN:} prefix, which
     * is the shape every failure detail in {@link InvariantVerifier} already has. Kept so a caller that
     * only holds a detail string cannot end up with no code at all; every production call site passes
     * the code explicitly.
     */
    public static Verdict pass(String rule, String detail) {
        return new Verdict(rule, true, deriveCode(detail, true), detail);
    }

    public static Verdict fail(String rule, String detail) {
        return new Verdict(rule, false, deriveCode(detail, false), detail);
    }

    /** Package-visible so a test can fire it BOTH ways (a detail that leads with a token, and one that
     *  does not) rather than trusting that it only ever takes one branch. */
    static String deriveCode(String detail, boolean pass) {
        if (detail != null) {
            Matcher m = LEADING_TOKEN.matcher(detail);
            if (m.matches()) {
                return m.group(1);
            }
        }
        return pass ? CODE_OK : CODE_FAILED;
    }
}
