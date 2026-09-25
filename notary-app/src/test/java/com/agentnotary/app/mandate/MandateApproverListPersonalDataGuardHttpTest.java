package com.agentnotary.app.mandate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.app.auth.ApiKeyRegistry;
import com.agentnotary.app.auth.SyntheticTestApiKeys;
import com.agentnotary.app.keys.NotaryKeyManager;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;

/**
 * Round 2 of 2026-09-24, gate AMEND-84 finding 5d / action A2: the approverAllowList screen had no test (a
 * mutant removing it stayed green). An approver entry shaped like an e-mail or a card number is refused 400,
 * the value is never echoed, and no mandate id is consumed; a clean approver id is registered (control).
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = "agent-notary.test-context=approver-list-guard")
class MandateApproverListPersonalDataGuardHttpTest {

    private static final String P = "approver-guard-corp";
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
    private ApiKeyRegistry apiKeys;

    /** Round 5 (2026-09-25): ids are opaque, so "nothing registered" is the registry's own count, not the id number. */
    @Autowired
    private com.agentnotary.core.mandate.MandateRegistry mandateRegistry;

    private final HttpClient http = HttpClient.newHttpClient();

    private HttpResponse<String> register(String approverEntry) throws Exception {
        String json = "{\"principalId\":\"" + P + "\",\"agentId\":\"agent-approver\","
                + "\"validFrom\":\"2026-01-01T00:00:00Z\",\"validUntil\":\"2027-01-01T00:00:00Z\","
                + "\"perTransactionMaxMinor\":1000000,\"perDayMaxMinor\":10000000,"
                + "\"allowedCurrencies\":[\"USD\"],\"counterpartyAllowList\":[],\"counterpartyDenyList\":[],"
                + "\"approvalRequiredThresholdMinor\":50000,\"approverAllowList\":[\"" + approverEntry + "\"],"
                + "\"openingBalanceMinor\":100000000}";
        return http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/mandates"))
                        .header("Content-Type", "application/json")
                        .header("Authorization", "Bearer " + SyntheticTestApiKeys.keyFor(apiKeys, P))
                        .POST(HttpRequest.BodyPublishers.ofString(json)).build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private static String idOf(HttpResponse<String> r) {
        assertEquals(201, r.statusCode(), r.body());
        Matcher m = MANDATE_ID.matcher(r.body());
        assertTrue(m.find(), r.body());
        return m.group(1);
    }

    private static void assertRefusedWithoutEcho(HttpResponse<String> r, String value) {
        assertEquals(400, r.statusCode(), "an approver entry shaped like personal data must be refused: " + r.body());
        assertTrue(r.body().contains("\"code\":\"IDENTIFIER_LOOKS_LIKE_PERSONAL_DATA\""), r.body());
        assertTrue(r.body().contains("approverAllowList["), "the refusal must name the list: " + r.body());
        assertFalse(r.body().contains(value), "the refused value must never be echoed");
    }

    @Test
    void approverEntriesShapedLikeAnEmailOrACardAreRefusedAndConsumeNoId() throws Exception {
        idOf(register("approver-ops-1"));
        int first = mandateRegistry.registeredCount();

        String email = "juan.approver@example.com";
        assertRefusedWithoutEcho(register(email), email);
        String card = "4111111111111111";
        assertRefusedWithoutEcho(register(card), card);

        assertEquals(first, mandateRegistry.registeredCount(), "a refused registration must register nothing");
        idOf(register("approver-ops-2"));
        assertEquals(first + 1, mandateRegistry.registeredCount(), "control: a clean registration registers one");
    }
}
