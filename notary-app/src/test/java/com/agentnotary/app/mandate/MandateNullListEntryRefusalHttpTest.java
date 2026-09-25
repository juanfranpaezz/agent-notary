package com.agentnotary.app.mandate;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.agentnotary.app.auth.ApiKeyRegistry;
import com.agentnotary.app.auth.SyntheticTestApiKeys;
import com.agentnotary.app.keys.NotaryKeyManager;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;

/**
 * Third gate of 2026-09-25, action A4. A registration whose list held a {@code null} entry answered 500 (Spring's bare
 * error body) and used up a mandate id, because {@code MandateRegistry.register} takes the id before copying the lists.
 * It must be a 400 in the API's refusal shape {@code {code, message}} ({@code INGEST_FIELD_MALFORMED}), and consume no
 * id: the next valid registration gets the very next number. The same holds for an amendment. RED at the round-3 tree.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = "agent-notary.test-context=mandate-null-list-entry")
class MandateNullListEntryRefusalHttpTest {

    private static final String P = "nullentry-corp";
    private static final ObjectMapper JSON = new ObjectMapper();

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

    private static String mandate(String currenciesJson, String approversJson) {
        return "{\"principalId\":\"" + P + "\",\"agentId\":\"agent-null\",\"validFrom\":null,"
                + "\"validUntil\":\"2027-01-01T00:00:00Z\",\"perTransactionMaxMinor\":1000000,\"perDayMaxMinor\":10000000,"
                + "\"allowedCurrencies\":" + currenciesJson + ",\"counterpartyAllowList\":[],\"counterpartyDenyList\":[],"
                + "\"approvalRequiredThresholdMinor\":null,\"approverAllowList\":" + approversJson
                + ",\"openingBalanceMinor\":100000000}";
    }

    private static long idNumber(HttpResponse<byte[]> r) throws Exception {
        assertEquals(201, r.statusCode(), new String(r.body()));
        return Long.parseLong(JSON.readTree(r.body()).get("mandateId").asText().substring("mandate-".length()));
    }

    private static void assertRefused400(String what, HttpResponse<byte[]> r) throws Exception {
        assertEquals(400, r.statusCode(), what + ": " + new String(r.body()));
        assertEquals("INGEST_FIELD_MALFORMED", JSON.readTree(r.body()).get("code").asText(), what + ": " + new String(r.body()));
    }

    @Test
    void aNullListEntryIsRefusedAndConsumesNoMandateId() throws Exception {
        long first = idNumber(send("/api/mandates", mandate("[\"USD\"]", "null")));
        assertRefused400("approverAllowList [null]", send("/api/mandates", mandate("[\"USD\"]", "[null]")));
        assertRefused400("allowedCurrencies [USD, null]", send("/api/mandates", mandate("[\"USD\",null]", "null")));
        long next = idNumber(send("/api/mandates", mandate("[\"USD\"]", "null")));
        assertEquals(first + 1, next, "a refused registration must not use up a mandate id");

        String id = "mandate-" + next;
        assertRefused400("amend, allowedCurrencies [null]", send("/api/mandates/" + id + "/amend", mandate("[null]", "null")));
        assertEquals(1, JSON.readTree(send("/api/mandates/" + id + "/versions", null).body()).size(), "no version 2");
    }
}
