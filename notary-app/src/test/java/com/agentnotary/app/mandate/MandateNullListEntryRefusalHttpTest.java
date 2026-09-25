package com.agentnotary.app.mandate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.app.auth.ApiKeyRegistry;
import com.agentnotary.app.auth.SyntheticTestApiKeys;
import com.agentnotary.app.keys.NotaryKeyManager;
import com.agentnotary.core.mandate.MandateRegistry;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;

/**
 * Round 4 (third gate of 2026-09-25, action A4): a {@code null} entry in a mandate list answered 500 after
 * {@code MandateRegistry.register} had already used up a mandate id. It is refused 400 {@code INGEST_FIELD_MALFORMED}
 * before the registry is touched, at registration and at amendment.
 *
 * <p><b>Round 5 (2026-09-25, S65a):</b> round 4 exercised only {@code approverAllowList} and {@code allowedCurrencies}
 * at registration and {@code allowedCurrencies} at amendment. This class now exercises ALL FOUR lists on BOTH paths,
 * and the "registered nothing" observable is the registry's own count ({@link MandateRegistry#registeredCount()}),
 * because since round 5 the id is opaque and no longer reveals a number. Each refused case is paired with a control:
 * the same body without the {@code null} registers (so the body was valid apart from the entry under test).
 *
 * <p>Both-ways proof of this instrument (coder note, 2026-09-25): with {@code counterpartyDenyList} removed from
 * {@code MandateController.refuseAnyNullEntry} the registration test FAILS naming that list; restored, it passes.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = "agent-notary.test-context=mandate-null-list-entry")
class MandateNullListEntryRefusalHttpTest {

    private static final String P = "nullentry-corp";
    private static final ObjectMapper JSON = new ObjectMapper();
    static final List<String> LISTS = List.of("allowedCurrencies", "counterpartyAllowList", "counterpartyDenyList",
            "approverAllowList");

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

    @Autowired
    private MandateRegistry registry;

    private final HttpClient http = HttpClient.newHttpClient();

    private HttpResponse<byte[]> send(String path, String jsonOrNull) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path))
                .header("Authorization", "Bearer " + SyntheticTestApiKeys.keyFor(apiKeys, P));
        if (jsonOrNull != null) {
            b.header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(jsonOrNull));
        } else {
            b.GET();
        }
        return http.send(b.build(), HttpResponse.BodyHandlers.ofByteArray());
    }

    /** A valid mandate body in which ONLY {@code listWithNull} (or none, when {@code null}) carries a {@code null} entry;
     *  the entry sits beside a valid one where the list would otherwise be empty, so the list is non-trivial. */
    private static String mandate(String listWithNull) {
        String currencies = "allowedCurrencies".equals(listWithNull) ? "[\"USD\",null]" : "[\"USD\"]";
        String allow = "counterpartyAllowList".equals(listWithNull) ? "[\"vendor-a\",null]" : "[]";
        String deny = "counterpartyDenyList".equals(listWithNull) ? "[null,\"vendor-x\"]" : "[]";
        String approvers = "approverAllowList".equals(listWithNull) ? "[null]" : "null";
        return "{\"principalId\":\"" + P + "\",\"agentId\":\"agent-null\",\"validFrom\":null,"
                + "\"validUntil\":\"2027-01-01T00:00:00Z\",\"perTransactionMaxMinor\":1000000,\"perDayMaxMinor\":10000000,"
                + "\"allowedCurrencies\":" + currencies + ",\"counterpartyAllowList\":" + allow
                + ",\"counterpartyDenyList\":" + deny + ",\"approvalRequiredThresholdMinor\":null,"
                + "\"approverAllowList\":" + approvers + ",\"openingBalanceMinor\":100000000}";
    }

    private static String idOf(HttpResponse<byte[]> r) throws Exception {
        assertEquals(201, r.statusCode(), new String(r.body()));
        return JSON.readTree(r.body()).get("mandateId").asText();
    }

    private static void assertRefused400NamingTheList(String list, String what, HttpResponse<byte[]> r) throws Exception {
        String body = new String(r.body());
        assertEquals(400, r.statusCode(), what + ": " + body);
        JsonNode json = JSON.readTree(r.body());
        assertEquals("INGEST_FIELD_MALFORMED", json.get("code").asText(), what + ": " + body);
        assertTrue(json.get("message").asText().contains(list), what + ": the refusal must name the list: " + body);
    }

    @Test
    void aNullEntryInAnyOfTheFourListsIsRefusedAtRegistrationAndRegistersNothing() throws Exception {
        for (String list : LISTS) {
            int before = registry.registeredCount();
            assertRefused400NamingTheList(list, "register with null in " + list, send("/api/mandates", mandate(list)));
            assertEquals(before, registry.registeredCount(), "a refused registration (null in " + list
                    + ") must register nothing");
            // control: the same body without the null registers exactly one mandate
            idOf(send("/api/mandates", mandate(null)));
            assertEquals(before + 1, registry.registeredCount(), "control: the clean body registers one");
        }
    }

    @Test
    void aNullEntryInAnyOfTheFourListsIsRefusedAtAmendmentAndCreatesNoVersion2() throws Exception {
        for (String list : LISTS) {
            String id = idOf(send("/api/mandates", mandate(null)));
            int before = registry.registeredCount();
            assertRefused400NamingTheList(list, "amend with null in " + list,
                    send("/api/mandates/" + id + "/amend", mandate(list)));
            assertEquals(1, JSON.readTree(send("/api/mandates/" + id + "/versions", null).body()).size(),
                    "no version 2 after a refused amendment (null in " + list + ")");
            assertEquals(1, registry.allVersions(id).size(), "registry: still one version (null in " + list + ")");
            assertEquals(before, registry.registeredCount(), "a refused amendment registers no new id");
            // control: the same body without the null amends to version 2
            int amended = send("/api/mandates/" + id + "/amend", mandate(null)).statusCode();
            assertTrue(amended / 100 == 2, "control: clean amend, status " + amended);
            assertEquals(2, registry.allVersions(id).size(), "control: version 2 exists");
        }
    }
}
