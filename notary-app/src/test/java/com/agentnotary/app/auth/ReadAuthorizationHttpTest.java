package com.agentnotary.app.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.app.keys.NotaryKeyManager;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;

/**
 * Round 2 of 2026-09-24, owner's third fix (16:22): reads of principal data sit behind the caller's key and
 * return ONLY that principal's data. Another principal's acta or mandate answers 404 with the same body as an
 * id that does not exist (never 403, which would confirm existence); sequential mandate ids enumerated with
 * one key yield only that key's mandates; no key -> 401. The public key stays open (offline verification).
 * RED at the round-1 tree (every GET was open and unscoped).
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = "agent-notary.test-context=read-authorization")
class ReadAuthorizationHttpTest {

    private static final String A = "read-corp-a";
    private static final String B = "read-corp-b";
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

    /** Independent oracle for the enumeration check: who really owns mandate-n, straight from the registry. */
    @Autowired
    private com.agentnotary.core.mandate.MandateRegistry mandateRegistry;

    private final HttpClient http = HttpClient.newHttpClient();

    private HttpResponse<String> send(String path, String jsonOrNull, String principalOrNull) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path));
        if (principalOrNull != null) {
            b.header("Authorization", "Bearer " + SyntheticTestApiKeys.keyFor(apiKeys, principalOrNull));
        }
        if (jsonOrNull != null) {
            b.header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(jsonOrNull));
        } else {
            b.GET();
        }
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    private String registerAs(String principal) throws Exception {
        HttpResponse<String> r = send("/api/mandates", "{\"principalId\":\"" + principal + "\",\"agentId\":\"agent-read\","
                + "\"validFrom\":\"2026-01-01T00:00:00Z\",\"validUntil\":\"2027-01-01T00:00:00Z\","
                + "\"perTransactionMaxMinor\":1000000,\"perDayMaxMinor\":10000000,"
                + "\"allowedCurrencies\":[\"USD\"],\"counterpartyAllowList\":[],\"counterpartyDenyList\":[],"
                + "\"approvalRequiredThresholdMinor\":null,\"openingBalanceMinor\":100000000}", principal);
        assertEquals(201, r.statusCode(), r.body());
        return JSON.readTree(r.body()).get("mandateId").asText();
    }

    private String submitAs(String principal, String mandateId) throws Exception {
        String ref = "read-" + UUID.randomUUID();
        HttpResponse<String> r = send("/api/actions", "{\"mandateId\":\"" + mandateId + "\",\"mandateVersion\":1,"
                + "\"actionType\":\"pay\",\"counterpartyId\":\"vendor-read\",\"amountMinor\":4000,\"currency\":\"USD\","
                + "\"railReference\":\"rail-" + ref + "\",\"agentIntentHash\":\"intent-" + ref + "\","
                + "\"occurredAt\":\"" + Instant.now() + "\",\"clientActionRef\":\"" + ref + "\"}", principal);
        assertEquals(201, r.statusCode(), r.body());
        return JSON.readTree(r.body()).get("actaId").asText();
    }

    /** A 404 body minus the two fields that differ per request by construction (timestamp, path). */
    private static String withoutVolatileFields(String body) throws Exception {
        JsonNode node = JSON.readTree(body);
        if (node instanceof ObjectNode o) {
            o.remove(List.of("timestamp", "path"));
        }
        return node.toString();
    }

    @Test
    void aPrincipalReadsOnlyItsOwnActasAndMandates() throws Exception {
        String mandateA = registerAs(A);
        String mandateB = registerAs(B);
        String actaA = submitAs(A, mandateA);
        String actaB = submitAs(B, mandateB);

        HttpResponse<String> own = send("/api/actas/" + actaA, null, A);
        assertEquals(200, own.statusCode(), own.body());
        assertTrue(own.body().contains(actaA));

        HttpResponse<String> other = send("/api/actas/" + actaB, null, A);
        HttpResponse<String> unknown = send("/api/actas/acta-" + UUID.randomUUID(), null, A);
        assertEquals(404, other.statusCode(), "A must not read B's acta: " + other.body());
        assertEquals(404, unknown.statusCode(), unknown.body());
        assertEquals(withoutVolatileFields(unknown.body()), withoutVolatileFields(other.body()),
                "B's acta must be indistinguishable from an acta that does not exist");
        assertFalse(other.body().contains(B));

        JsonNode list = JSON.readTree(send("/api/actas", null, A).body());
        Set<String> listed = new HashSet<>();
        Set<Long> ownSeqs = new HashSet<>();
        for (JsonNode acta : list) {
            assertEquals(A, acta.get("mandateSnapshot").get("principalId").asText(), "the list leaked another principal");
            listed.add(acta.get("actaId").asText());
            ownSeqs.add(acta.get("chainSeq").asLong());
        }
        assertTrue(listed.contains(actaA));
        assertFalse(listed.contains(actaB));

        HttpResponse<String> audit = send("/api/actas/audit-chain", null, A);
        assertEquals(200, audit.statusCode(), audit.body());
        for (JsonNode link : JSON.readTree(audit.body()).get("links")) {
            assertTrue(ownSeqs.contains(link.get("chainSeq").asLong()), "the audit leaked another principal's link");
        }

        assertEquals(200, send("/api/mandates/" + mandateA, null, A).statusCode());
        HttpResponse<String> otherMandate = send("/api/mandates/" + mandateB, null, A);
        HttpResponse<String> unknownMandate = send("/api/mandates/mandate-424242", null, A);
        assertEquals(404, otherMandate.statusCode(), otherMandate.body());
        assertEquals(withoutVolatileFields(unknownMandate.body()), withoutVolatileFields(otherMandate.body()));
        assertEquals(404, send("/api/mandates/" + mandateB + "/versions/1", null, A).statusCode());
        HttpResponse<String> otherVersions = send("/api/mandates/" + mandateB + "/versions", null, A);
        HttpResponse<String> unknownVersions = send("/api/mandates/mandate-424242/versions", null, A);
        assertEquals(unknownVersions.statusCode(), otherVersions.statusCode());
        assertEquals(withoutVolatileFields(unknownVersions.body()), withoutVolatileFields(otherVersions.body()));

        // Round 5 (2026-09-25): ids are opaque (128 random bits), so there is no sequence to enumerate. What a holder
        // of A's key can still try is a guess derived from its own id; it must answer exactly like a missing id.
        assertTrue(mandateA.matches("mandate-[0-9a-f]{32}"), "opaque id shape: " + mandateA);
        assertFalse(mandateA.substring("mandate-".length()).chars().allMatch(Character::isDigit), "must not be a counter: " + mandateA);
        String guess = mandateA.substring(0, mandateA.length() - 1) + (mandateA.endsWith("0") ? "1" : "0");
        assertTrue(mandateRegistry.latest(guess).isEmpty(), "the guessed neighbour must not exist: " + guess);
        HttpResponse<String> guessed = send("/api/mandates/" + guess, null, A);
        assertEquals(404, guessed.statusCode(), guessed.body());
        assertEquals(withoutVolatileFields(unknownMandate.body()), withoutVolatileFields(guessed.body()));
        assertEquals(404, send("/api/mandates/" + mandateB, null, A).statusCode(), "B's mandate with A's key must yield nothing");
    }

    @Test
    void everyPrincipalDataReadWithoutAKeyIs401ButThePublicKeyStaysOpen() throws Exception {
        String mandateA = registerAs(A);
        String actaA = submitAs(A, mandateA);
        for (String path : List.of("/api/actas", "/api/actas/" + actaA, "/api/actas/audit-chain",
                "/api/mandates/" + mandateA, "/api/mandates/" + mandateA + "/versions",
                "/api/mandates/" + mandateA + "/versions/1")) {
            HttpResponse<String> r = send(path, null, null);
            assertEquals(401, r.statusCode(), path + " answered without a key: " + r.body());
            assertTrue(r.body().contains("\"code\":\"API_KEY_REQUIRED\""), r.body());
        }
        HttpResponse<String> pem = send("/api/notary/public-key", null, null);
        assertEquals(200, pem.statusCode());
        assertTrue(pem.body().startsWith("-----BEGIN"));
    }
}
