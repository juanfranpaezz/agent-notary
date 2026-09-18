package com.agentnotary.app.ingest;

import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Refuses an ingest whose identifiers are not identifiers at all but PERSONAL OR PAYMENT DATA
 * (PRIVACY-DESIGN-v0 change C2 / ACTION A9).
 *
 * <p><b>Why.</b> An acta is a permanent, hash-chained, signed record; the chain cannot forget
 * (PRIVACY-DESIGN section 3.4). Whatever a client puts in {@code counterpartyId} is sealed into the
 * canonical facts of that acta AND of every later acta's chain, forever. A client integrating in a hurry
 * will reach for the value it already has - the payee's e-mail address, their IBAN, or worse the card
 * number - and the notary will faithfully notarise it into a record designed never to be deleted. That is
 * a data-protection incident created by the trust product itself, and it is cheapest to stop at the door.
 *
 * <p><b>What this is NOT.</b> It is not PII detection and it does not pretend to be: a name, a phone
 * number, a national id or an address all pass. It catches the three shapes that are unambiguous, common,
 * and severe, and it says so in its refusal. The remaining exposure is disclosed in README Limits.
 *
 * <p>Every check is structural AND arithmetic where an arithmetic check exists (Luhn for a PAN, ISO 7064
 * mod-97 for an IBAN), so an ordinary 16-digit merchant id or a {@code DE}-prefixed vendor code does not
 * get refused for looking vaguely like the real thing.
 */
public final class IdentifierPrivacyGuard {

    /** The refusal code a client sees. Value-free, like a verdict code. */
    public static final String REFUSAL_CODE = "IDENTIFIER_LOOKS_LIKE_PERSONAL_DATA";

    private static final Pattern EMAIL = Pattern.compile("^[^@\\s]+@[^@\\s.]+(\\.[^@\\s.]+)+$");
    private static final Pattern IBAN_SHAPE = Pattern.compile("^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$");
    private static final Pattern DIGITS_13_TO_19 = Pattern.compile("^[0-9]{13,19}$");

    private IdentifierPrivacyGuard() {
    }

    /** The reason this value is refused, or {@code null} when it is acceptable. */
    public static String refusalReasonOrNull(String fieldName, String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        String compact = value.replace(" ", "").replace("-", "").trim();
        if (EMAIL.matcher(value.trim()).matches()) {
            return REFUSAL_CODE + ": " + fieldName + " looks like an E-MAIL ADDRESS. An acta is permanent "
                    + "and hash-chained, so anything placed here can never be erased from the chain. Use a "
                    + "stable internal identifier (a customer id, a vendor code) and keep the e-mail in your "
                    + "own system.";
        }
        if (looksLikeIban(compact)) {
            return REFUSAL_CODE + ": " + fieldName + " looks like an IBAN (it has IBAN structure and a "
                    + "valid ISO 7064 mod-97 check digit). Bank account numbers must not be sealed into a "
                    + "permanent chained record. Use a stable internal identifier instead.";
        }
        if (looksLikePan(compact)) {
            return REFUSAL_CODE + ": " + fieldName + " looks like a PAYMENT CARD NUMBER (13-19 digits with "
                    + "a valid Luhn check digit). Card data must never reach this service. Use a stable "
                    + "internal identifier or a network token instead.";
        }
        return null;
    }

    /** Package-visible so a test can fire it BOTH ways rather than only observing the refusal branch. */
    static boolean looksLikePan(String compactValue) {
        return DIGITS_13_TO_19.matcher(compactValue).matches() && luhnValid(compactValue);
    }

    static boolean looksLikeIban(String compactValue) {
        String upper = compactValue.toUpperCase(Locale.ROOT);
        return IBAN_SHAPE.matcher(upper).matches() && iso7064Mod97(upper) == 1;
    }

    static boolean luhnValid(String digits) {
        int sum = 0;
        boolean doubleIt = false;
        for (int i = digits.length() - 1; i >= 0; i--) {
            int d = digits.charAt(i) - '0';
            if (doubleIt) {
                d *= 2;
                if (d > 9) {
                    d -= 9;
                }
            }
            sum += d;
            doubleIt = !doubleIt;
        }
        return sum % 10 == 0;
    }

    /** ISO 7064 mod-97-10 over the IBAN with the first four characters rotated to the end and letters
     *  expanded to two digits. A real IBAN yields 1. */
    static int iso7064Mod97(String iban) {
        String rearranged = iban.substring(4) + iban.substring(0, 4);
        int remainder = 0;
        for (int i = 0; i < rearranged.length(); i++) {
            char c = rearranged.charAt(i);
            int value = Character.isDigit(c) ? c - '0' : c - 'A' + 10;
            remainder = value > 9 ? (remainder * 100 + value) % 97 : (remainder * 10 + value) % 97;
        }
        return remainder;
    }
}
