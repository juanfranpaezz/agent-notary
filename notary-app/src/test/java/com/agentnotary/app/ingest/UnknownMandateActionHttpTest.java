package com.agentnotary.app.ingest;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.app.acta.ActaStore;
import com.agentnotary.app.auth.ApiKeyRegistry;
import com.agentnotary.app.auth.SyntheticTestApiKeys;
import com.agentnotary.app.keys.NotaryKeyManager;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.time.Instant;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;

/**
 * Round 2 of 2026-09-24, gate AMEND-84 finding 3d / action A3: an action naming a mandate id that does not
 * exist used to be witnessed (201) and to RESERVE its clientActionRef under that id. Mandate ids are
 * sequential, so principal B's key could pre-claim a ref on principal A's NEXT mandate and A's own later
 * action with that ref was refused 409. Now: 404 MANDATE_NOT_FOUND, no acta, no reservation.
 * The round-2/3 form of the first test reproduced the exact sequence the gate ran and was RED at the round-1
 * tree (201, then 409). Since round 5 (opaque ids) that sequence cannot be run, and neither test here observes
 * a reservation: see the first test's javadoc for what they do prove.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = "agent-notary.test-context=unknown-mandate-action")
class UnknownMandateActionHttpTest {

    private static final String A = "unknown-mandate-corp-a";
    private static final String B = "unknown-mandate-corp-b";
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

    @Autowired
    private ActaStore actaStore;

    private final HttpClient http = HttpClient.newHttpClient();

    private HttpResponse<String> post(String path, String json, String principal) throws Exception {
        return http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path))
                        .header("Content-Type", "application/json")
                        .header("Authorization", "Bearer " + SyntheticTestApiKeys.keyFor(apiKeys, principal))
                        .POST(HttpRequest.BodyPublishers.ofString(json)).build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private static String mandate(String principal) {
        return "{\"principalId\":\"" + principal + "\",\"agentId\":\"agent-unknown\","
                + "\"validFrom\":\"2026-01-01T00:00:00Z\",\"validUntil\":\"2027-01-01T00:00:00Z\","
                + "\"perTransactionMaxMinor\":1000000,\"perDayMaxMinor\":10000000,"
                + "\"allowedCurrencies\":[\"USD\"],\"counterpartyAllowList\":[],\"counterpartyDenyList\":[],"
                + "\"approvalRequiredThresholdMinor\":null,\"openingBalanceMinor\":100000000}";
    }

    private static String action(String mandateId, String clientActionRef) {
        return "{\"mandateId\":\"" + mandateId + "\",\"mandateVersion\":1,\"actionType\":\"pay\","
                + "\"counterpartyId\":\"vendor-unknown\",\"amountMinor\":4000,\"currency\":\"USD\","
                + "\"railReference\":\"rail-" + clientActionRef + "\",\"agentIntentHash\":\"intent-" + clientActionRef
                + "\",\"occurredAt\":\"" + Instant.now() + "\",\"clientActionRef\":\"" + clientActionRef + "\"}";
    }

    private String register(String principal) throws Exception {
        HttpResponse<String> r = post("/api/mandates", mandate(principal), principal);
        assertEquals(201, r.statusCode(), r.body());
        Matcher m = MANDATE_ID.matcher(r.body());
        assertTrue(m.find(), r.body());
        return m.group(1);
    }

    /** Round 5 (2026-09-25): mandate ids are opaque, so B can no longer compute A's NEXT id and pre-claim a ref on
     *  it (the round-3 form of this test). What this test PROVES: B's action naming an id that does not exist is
     *  refused {@code 404 MANDATE_NOT_FOUND} and produces no acta, and A can afterwards use the same ref on A's own
     *  mandate (201). What it does NOT prove: that no reservation was made under the unknown id. Refs are keyed by
     *  (mandateId, ref) ({@code ActaStore.clientActionRefKey}), so a ref reserved under the unknown id could not
     *  collide with the same ref under A's id, and the final "not 409" check passes either way (round-5 gate, A2).
     *  That nothing is reserved rests on {@code IngestController.submit} throwing the 404 before
     *  {@code actaStore.ingest} is called, which this test does not observe directly. */
    @Test
    void anActionOnAnUnknownMandateIdIsRefusedWithNoActaAndItsRefStaysUsableOnAnotherMandate() throws Exception {
        String unknown = "mandate-" + "0".repeat(32);
        String ref = "preclaim-" + UUID.randomUUID();
        int actasBefore = actaStore.all().size();

        HttpResponse<String> preClaim = post("/api/actions", action(unknown, ref), B);
        assertEquals(404, preClaim.statusCode(), "an action on a mandate id that does not exist must be refused: "
                + preClaim.body());
        assertTrue(preClaim.body().contains("\"code\":\"MANDATE_NOT_FOUND\""), preClaim.body());
        assertEquals(actasBefore, actaStore.all().size(), "a refused action must produce no acta");

        String own = register(A);
        assertNotEquals(unknown, own);
        assertFalse(own.substring("mandate-".length()).chars().allMatch(Character::isDigit), "must not be a counter: " + own);
        HttpResponse<String> ownAction = post("/api/actions", action(own, ref), A);
        assertEquals(201, ownAction.statusCode(), "A's own action with the ref B tried must be witnessed, not 409: "
                + ownAction.body());
        assertEquals(actasBefore + 1, actaStore.all().size());
    }

    @Test
    void aMadeUpMandateIdIsRefusedEvenWithAValidKey() throws Exception {
        int actasBefore = actaStore.all().size();
        HttpResponse<String> r = post("/api/actions", action("mandate-424242", "made-up-" + UUID.randomUUID()), A);
        assertEquals(404, r.statusCode(), r.body());
        assertTrue(r.body().contains("\"code\":\"MANDATE_NOT_FOUND\""), r.body());
        assertEquals(actasBefore, actaStore.all().size());
    }
}
