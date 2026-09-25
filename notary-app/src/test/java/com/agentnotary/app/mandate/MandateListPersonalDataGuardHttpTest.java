package com.agentnotary.app.mandate;

import com.agentnotary.app.auth.ApiKeyRegistry;
import com.agentnotary.app.auth.SyntheticTestApiKeys;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.app.keys.NotaryKeyManager;
import java.nio.file.Path;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;

/**
 * FIX 2 of 2026-09-24 (owner authorisation 15:46, "2. si, autorizo"): the personal-data guard that screens
 * counterpartyId / approverId / principalId now screens EVERY entry of the mandate allow- and deny-lists,
 * at registration AND at amendment. Before this fix the verifier (meta/cache/_verifier-fidez-trust-pitch-
 * synthesis-gate-2026-09-24.md, run 1) registered allow ["DE89370400440532013000","juan@example.com"] and
 * deny ["4111111111111111"] with HTTP 201, and the IBAN and the e-mail were sealed into the next acta's
 * mandateSnapshot. RED at the base tree (every refusal below answered 201); GREEN after the fix.
 *
 * <p>"Nothing registered" is proven through the server-assigned id sequence (mandate-N, one global
 * AtomicLong): a clean registration before and after the refused one must be N and N+1.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = "agent-notary.test-context=mandate-list-personal-data-guard")
class MandateListPersonalDataGuardHttpTest {

    private static final String PRINCIPAL = "list-corp";
    private static final String IBAN = "DE89370400440532013000";
    private static final String EMAIL = "juan@example.com";
    private static final String CARD = "4111111111111111";
    private static final Pattern MANDATE_ID = Pattern.compile("\"mandateId\":\"(mandate-[0-9a-f]+)\"");

    @TempDir
    static Path keyDir;

    @BeforeAll
    static void configureKeyDir() {
        System.setProperty(NotaryKeyManager.ENV_VAR, keyDir.toString());
    }

    @LocalServerPort
    private int port;

    @Autowired
    private TestRestTemplate rest;

    @Autowired
    private ApiKeyRegistry apiKeys;

    /** Round 5 (2026-09-25): ids are opaque, so "nothing registered" is the registry's own count, not the id number. */
    @Autowired
    private com.agentnotary.core.mandate.MandateRegistry mandateRegistry;

    private static String mandate(String allowJson, String denyJson) {
        return mandate(allowJson, denyJson, "\"2026-01-01T00:00:00Z\"");
    }

    /** {@code validFromJson} is {@code null} for an amendment: an amendment dated in the past is refused as
     *  BACKDATED (open item O7) before any list is looked at, which would hide what this test measures. */
    private static String mandate(String allowJson, String denyJson, String validFromJson) {
        return "{\"principalId\":\"" + PRINCIPAL + "\",\"agentId\":\"agent-007\","
                + "\"validFrom\":" + validFromJson + ",\"validUntil\":\"2027-01-01T00:00:00Z\","
                + "\"perTransactionMaxMinor\":10000,\"perDayMaxMinor\":100000,"
                + "\"allowedCurrencies\":[\"USD\"],\"counterpartyAllowList\":" + allowJson + ","
                + "\"counterpartyDenyList\":" + denyJson + ","
                + "\"approvalRequiredThresholdMinor\":null,\"openingBalanceMinor\":1000000}";
    }

    private HttpHeaders headers() {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        headers.setBearerAuth(SyntheticTestApiKeys.keyFor(apiKeys, PRINCIPAL));
        return headers;
    }

    private ResponseEntity<String> post(String path, String json) {
        return rest.exchange("http://localhost:" + port + path, HttpMethod.POST,
                new HttpEntity<>(json, headers()), String.class);
    }

    private long registerCleanAndReturnSequence() {
        ResponseEntity<String> response = post("/api/mandates", mandate("[]", "[]"));
        assertEquals(201, response.getStatusCode().value(), String.valueOf(response.getBody()));
        Matcher m = MANDATE_ID.matcher(response.getBody());
        assertTrue(m.find(), "no mandate id in " + response.getBody());
        return mandateRegistry.registeredCount();
    }

    private void assertRefusedAndNothingRegistered(String json, String expectedField, String... mustNotEcho) {
        long before = registerCleanAndReturnSequence();
        ResponseEntity<String> response = post("/api/mandates", json);
        String body = String.valueOf(response.getBody());
        assertEquals(400, response.getStatusCode().value(), body);
        assertTrue(body.contains("\"code\":\"IDENTIFIER_LOOKS_LIKE_PERSONAL_DATA\""), body);
        assertTrue(body.contains(expectedField), "the refusal must name the field position: " + body);
        for (String value : mustNotEcho) {
            assertFalse(body.contains(value), "the refusal must never echo the refused value: " + body);
        }
        long after = registerCleanAndReturnSequence();
        assertEquals(before + 1, after, "a refused mandate must not consume a mandate id (nothing registered)");
    }

    @Test
    void anIbanInTheAllowList_isRefused400_namingItsPosition_andNothingIsRegistered() {
        assertRefusedAndNothingRegistered(mandate("[\"" + IBAN + "\"]", "[]"), "counterpartyAllowList[0]", IBAN);
    }

    @Test
    void anEmailInTheDenyList_isRefused400_namingItsPosition() {
        // Sorted natural order: "aaa-vendor" < "juan@example.com", so the e-mail is entry [1].
        assertRefusedAndNothingRegistered(mandate("[]", "[\"aaa-vendor\",\"" + EMAIL + "\"]"),
                "counterpartyDenyList[1]", EMAIL);
    }

    @Test
    void aCardNumberInTheDenyList_isRefused400() {
        assertRefusedAndNothingRegistered(mandate("[]", "[\"" + CARD + "\"]"), "counterpartyDenyList[0]", CARD);
    }

    /** The verifier's exact run-1 reproduction, which was sealed into an acta with HTTP 201. */
    @Test
    void theVerifiersExactReproduction_isNowRefused() {
        assertRefusedAndNothingRegistered(
                mandate("[\"" + IBAN + "\",\"" + EMAIL + "\"]", "[\"" + CARD + "\"]"),
                "counterpartyAllowList[0]", IBAN, EMAIL, CARD);
    }

    /** DOES-NOT-FIRE side: ordinary opaque ids in both lists still register. */
    @Test
    void cleanLists_stillRegister201() {
        ResponseEntity<String> response = post("/api/mandates",
                mandate("[\"vendor-001\",\"acme-supplies\"]", "[\"blocked-vendor\"]"));
        assertEquals(201, response.getStatusCode().value(), response.getBody());
        assertTrue(response.getBody().contains("vendor-001") && response.getBody().contains("blocked-vendor"),
                response.getBody());
    }

    /** The list-update path: an amendment that adds an IBAN is refused and creates no version 2. */
    @Test
    void anAmendmentAddingAnIbanToTheAllowList_isRefused_andNoVersion2() {
        ResponseEntity<String> created = post("/api/mandates", mandate("[]", "[]"));
        assertEquals(201, created.getStatusCode().value(), created.getBody());
        Matcher m = MANDATE_ID.matcher(created.getBody());
        assertTrue(m.find());
        String mandateId = m.group(1);

        ResponseEntity<String> amended = post("/api/mandates/" + mandateId + "/amend",
                mandate("[\"" + IBAN + "\"]", "[]", "null"));
        String body = String.valueOf(amended.getBody());
        assertEquals(400, amended.getStatusCode().value(), body);
        assertTrue(body.contains("counterpartyAllowList[0]"), body);
        assertFalse(body.contains(IBAN), body);

        String versions = rest.exchange("http://localhost:" + port + "/api/mandates/" + mandateId + "/versions",
                org.springframework.http.HttpMethod.GET, new org.springframework.http.HttpEntity<>(SyntheticTestApiKeys.jsonHeadersFor(apiKeys, PRINCIPAL)),
                String.class).getBody();
        assertEquals(1, versions.split("\"mandateId\"").length - 1, "no version 2 was created: " + versions);
    }
}
