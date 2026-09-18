package com.agentnotary.app.ingest;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/**
 * PRIVACY-DESIGN-v0 change C2 / ACTION A9: the ingest guard that refuses an identifier which is actually
 * personal or payment data.
 *
 * <p>Every check is fired BOTH ways on realistic values, because the failure mode of a guard like this is
 * not that it misses - it is that it refuses everything that vaguely resembles the shape, and an
 * integrator then works around it by mangling their ids. The arithmetic checks (Luhn, ISO 7064 mod-97)
 * are what buy the low false-refusal rate, so each has a near-miss case here.
 */
class IdentifierPrivacyGuardTest {

    // ---- e-mail ----

    @Test
    void emailAddresses_areRefused() {
        assertNotNull(IdentifierPrivacyGuard.refusalReasonOrNull("counterpartyId", "jane.doe@example.com"));
        assertNotNull(IdentifierPrivacyGuard.refusalReasonOrNull("counterpartyId", "a@b.co"));
        assertTrue(IdentifierPrivacyGuard.refusalReasonOrNull("counterpartyId", "jane@example.com")
                .contains("E-MAIL ADDRESS"));
    }

    @Test
    void identifiersThatMerelyContainAnAtSign_areNotRefused() {
        assertNull(IdentifierPrivacyGuard.refusalReasonOrNull("counterpartyId", "vendor-a"));
        assertNull(IdentifierPrivacyGuard.refusalReasonOrNull("counterpartyId", "acme@hq"),
                "no dot after the @, so it is not an address shape");
        assertNull(IdentifierPrivacyGuard.refusalReasonOrNull("counterpartyId", "customer@2026"),
                "no dotted domain: this is an internal id, not an address");
    }

    // ---- payment card number ----

    @Test
    void luhnValidCardNumbers_areRefused() {
        // Publicly documented TEST card numbers only - these are not anyone's card.
        for (String pan : new String[] {"4111111111111111", "5555555555554444", "378282246310005",
                                        "4111 1111 1111 1111", "4111-1111-1111-1111"}) {
            String reason = IdentifierPrivacyGuard.refusalReasonOrNull("counterpartyId", pan);
            assertNotNull(reason, "must refuse a Luhn-valid PAN: " + pan);
            assertTrue(reason.contains("PAYMENT CARD NUMBER"), reason);
        }
    }

    /** The whole point of checking Luhn rather than just the shape: a 16-digit merchant or invoice id is
     *  overwhelmingly likely NOT to be Luhn-valid, so it is accepted. */
    @Test
    void longNumericIdentifiersThatAreNotLuhnValid_areAccepted() {
        assertNull(IdentifierPrivacyGuard.refusalReasonOrNull("counterpartyId", "4111111111111112"),
                "one digit off a test PAN - not Luhn-valid, so it is an ordinary id");
        assertNull(IdentifierPrivacyGuard.refusalReasonOrNull("counterpartyId", "1234567890123"));
        assertNull(IdentifierPrivacyGuard.refusalReasonOrNull("counterpartyId", "20260917120000001"));
        assertFalse(IdentifierPrivacyGuard.looksLikePan("123456789012"), "12 digits is below the PAN range");
        assertFalse(IdentifierPrivacyGuard.looksLikePan("41111111111111111111"), "20 digits is above it");
        assertTrue(IdentifierPrivacyGuard.luhnValid("4111111111111111"));
        assertFalse(IdentifierPrivacyGuard.luhnValid("4111111111111112"));
    }

    // ---- IBAN ----

    @Test
    void validIbans_areRefused() {
        // Published specimen IBANs from the ISO 13616 registry examples.
        for (String iban : new String[] {"GB82WEST12345698765432", "DE89370400440532013000",
                                         "FR1420041010050500013M02606", "GB82 WEST 1234 5698 7654 32"}) {
            String reason = IdentifierPrivacyGuard.refusalReasonOrNull("counterpartyId", iban);
            assertNotNull(reason, "must refuse a mod-97-valid IBAN: " + iban);
            assertTrue(reason.contains("IBAN"), reason);
        }
    }

    /** IBAN-SHAPED but with a wrong check digit, and a German-looking vendor code: both accepted, which is
     *  why the mod-97 check is there instead of the shape alone. */
    @Test
    void ibanShapedIdentifiersWithABadCheckDigit_areAccepted() {
        assertNull(IdentifierPrivacyGuard.refusalReasonOrNull("counterpartyId", "DE00370400440532013000"),
                "wrong check digits: not an IBAN");
        assertNull(IdentifierPrivacyGuard.refusalReasonOrNull("counterpartyId", "DE12VENDORCODE00001"));
        assertTrue(IdentifierPrivacyGuard.looksLikeIban("GB82WEST12345698765432"));
        assertFalse(IdentifierPrivacyGuard.looksLikeIban("GB00WEST12345698765432"));
        assertFalse(IdentifierPrivacyGuard.looksLikeIban("vendor-a"));
    }

    // ---- the ordinary case, which must never be touched ----

    @Test
    void ordinaryIdentifiers_areAccepted() {
        for (String id : new String[] {"vendor-a", "acme-corp", "cfo-jane", "CUST-000123", "payee_42",
                                       "0x9a8b7c6d5e4f", "supplier.north.europe", null, "", "   "}) {
            assertNull(IdentifierPrivacyGuard.refusalReasonOrNull("counterpartyId", id),
                    "must accept an ordinary identifier: " + id);
        }
    }

    @Test
    void theRefusalNamesTheFieldAndTellsTheIntegratorWhatToDoInstead() {
        String reason = IdentifierPrivacyGuard.refusalReasonOrNull("humanApproval.approverId",
                "jane.doe@example.com");
        assertTrue(reason.startsWith(IdentifierPrivacyGuard.REFUSAL_CODE), reason);
        assertTrue(reason.contains("humanApproval.approverId"), reason);
        assertTrue(reason.contains("stable internal identifier"), reason);
    }
}
