package com.agentnotary.app.ingest;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import com.agentnotary.app.acta.ActaStore;
import com.agentnotary.app.auth.ApiKeyRegistry;
import com.agentnotary.app.auth.SyntheticTestApiKeys;
import com.agentnotary.app.keys.NotaryKeyManager;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.time.Instant;
import java.util.TreeSet;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;

/**
 * Round 3 of 2026-09-24 (round-2 gate residual "POST /api/actions is an existence oracle"). The write path answered
 * {@code 403} for another principal's mandate and {@code 404} for a mandate id that does not exist, so the status told
 * a key holder whether an id exists, although every read hides that. Both now answer {@code 404 MANDATE_NOT_FOUND}
 * with a byte-identical body and the same header names, nothing is posted, and the rightful owner's later action with
 * the same {@code clientActionRef} is still witnessed (nothing was reserved). RED at the round-2 tree (403).
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = "agent-notary.test-context=foreign-mandate-equal-404")
class ForeignMandateActionEqualNotFoundHttpTest {

    private static final String A = "equal404-corp-a";
    private static final String B = "equal404-corp-b";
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

    @Autowired
    private ActaStore actaStore;

    private final HttpClient http = HttpClient.newHttpClient();

    private HttpResponse<byte[]> post(String path, String json, String principal) throws Exception {
        return http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path))
                .header("Authorization", "Bearer " + SyntheticTestApiKeys.keyFor(apiKeys, principal))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json)).build(), HttpResponse.BodyHandlers.ofByteArray());
    }

    private static String action(String mandateId, String ref) {
        return "{\"mandateId\":\"" + mandateId + "\",\"mandateVersion\":1,"
                + "\"actionType\":\"pay\",\"counterpartyId\":\"vendor-equal404\",\"amountMinor\":4000,\"currency\":\"USD\","
                + "\"railReference\":\"rail-" + ref + "\",\"agentIntentHash\":\"intent-" + ref + "\","
                + "\"occurredAt\":\"" + Instant.now() + "\",\"clientActionRef\":\"" + ref + "\"}";
    }

    @Test
    void anotherPrincipalsMandateAnswersExactlyLikeOneThatDoesNotExist() throws Exception {
        HttpResponse<byte[]> reg = post("/api/mandates", "{\"principalId\":\"" + A + "\",\"agentId\":\"agent-eq\","
                + "\"validFrom\":\"2026-01-01T00:00:00Z\",\"validUntil\":\"2027-01-01T00:00:00Z\","
                + "\"perTransactionMaxMinor\":1000000,\"perDayMaxMinor\":10000000,"
                + "\"allowedCurrencies\":[\"USD\"],\"counterpartyAllowList\":[],\"counterpartyDenyList\":[],"
                + "\"approvalRequiredThresholdMinor\":null,\"openingBalanceMinor\":100000000}", A);
        assertEquals(201, reg.statusCode(), new String(reg.body()));
        String mandateOfA = JSON.readTree(reg.body()).get("mandateId").asText();
        int before = actaStore.all().size();

        HttpResponse<byte[]> foreign = post("/api/actions", action(mandateOfA, "eq-ref-1"), B);
        HttpResponse<byte[]> missing = post("/api/actions", action("mandate-987654", "eq-ref-2"), B);

        assertEquals(404, foreign.statusCode(), "another principal's mandate: " + new String(foreign.body()));
        assertEquals(404, missing.statusCode(), "a mandate that does not exist: " + new String(missing.body()));
        assertArrayEquals(missing.body(), foreign.body(), "the two refusals must be byte-identical; foreign="
                + new String(foreign.body()) + " missing=" + new String(missing.body()));
        assertEquals(new TreeSet<>(missing.headers().map().keySet()), new TreeSet<>(foreign.headers().map().keySet()),
                "the two refusals must carry the same header names");
        assertEquals("MANDATE_NOT_FOUND", JSON.readTree(foreign.body()).get("code").asText());
        assertFalse(new String(foreign.body()).contains(mandateOfA), "the refusal must not echo the id");
        assertEquals(before, actaStore.all().size(), "neither refusal may produce an acta");

        HttpResponse<byte[]> owner = post("/api/actions", action(mandateOfA, "eq-ref-1"), A);
        assertEquals(201, owner.statusCode(), "the owner's action with the same ref must still be witnessed: "
                + new String(owner.body()));
    }
}
