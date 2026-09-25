package com.agentnotary.app.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.app.keys.NotaryKeyManager;
import com.fasterxml.jackson.databind.ObjectMapper;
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
 * FIX 1 of 2026-09-24 (owner authorisation 15:46): every state-changing endpoint requires a per-principal
 * API key, and the principal a request acts for must be the one the key is bound to. Reproduces verifier
 * finding 3 (_verifier-fidez-trust-pitch-synthesis-gate-2026-09-24.md, run 2: a made-up mandate + action
 * with no credential got a signed acta, HTTP 201).
 *
 * <p>Uses the JDK {@link HttpClient} directly, NOT TestRestTemplate, so no test-side customisation can
 * attach a credential the test did not ask for. RED at the base tree (401/403 cases answered 201/200).
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = "agent-notary.test-context=ingest-authentication")
class IngestAuthenticationHttpTest {

    private static final String A = "auth-corp-a";
    private static final String B = "auth-corp-b";
    private static final Pattern MANDATE_ID = Pattern.compile("\"mandateId\":\"(mandate-[0-9a-f]+)\"");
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

    private HttpResponse<String> post(String path, String json, String authorizationHeaderOrNull) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json));
        if (authorizationHeaderOrNull != null) {
            b.header("Authorization", authorizationHeaderOrNull);
        }
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    private String bearer(String principal) {
        return "Bearer " + SyntheticTestApiKeys.keyFor(apiKeys, principal);
    }

    private HttpResponse<String> get(String path) throws Exception {
        return http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).GET().build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private static String mandate(String principal, String validFromJson) {
        return "{\"principalId\":\"" + principal + "\",\"agentId\":\"agent-auth\","
                + "\"validFrom\":" + validFromJson + ",\"validUntil\":\"2027-01-01T00:00:00Z\","
                + "\"perTransactionMaxMinor\":1000000,\"perDayMaxMinor\":10000000,"
                + "\"allowedCurrencies\":[\"USD\"],\"counterpartyAllowList\":[],\"counterpartyDenyList\":[],"
                + "\"approvalRequiredThresholdMinor\":null,\"openingBalanceMinor\":100000000}";
    }

    private static String mandate(String principal) {
        return mandate(principal, "\"2026-01-01T00:00:00Z\"");
    }

    private static String action(String mandateId) {
        String ref = "auth-" + UUID.randomUUID();
        return "{\"mandateId\":\"" + mandateId + "\",\"mandateVersion\":1,\"actionType\":\"pay\","
                + "\"counterpartyId\":\"vendor-auth\",\"amountMinor\":4000,\"currency\":\"USD\","
                + "\"railReference\":\"rail-" + ref + "\",\"agentIntentHash\":\"intent-" + ref + "\","
                + "\"occurredAt\":\"" + Instant.now() + "\",\"clientActionRef\":\"" + ref + "\"}";
    }

    private String registerAs(String principal) throws Exception {
        HttpResponse<String> r = post("/api/mandates", mandate(principal), bearer(principal));
        assertEquals(201, r.statusCode(), r.body());
        Matcher m = MANDATE_ID.matcher(r.body());
        assertTrue(m.find(), r.body());
        return m.group(1);
    }

    /** Round 5 (2026-09-25): ids are opaque, so "nothing registered" is read from the registry's own count. */
    @Autowired
    private com.agentnotary.core.mandate.MandateRegistry mandateRegistry;

    /** Round 2 (2026-09-24): GET /api/actas is now scoped to the caller's principal, so the GLOBAL count this
     *  helper always meant is read from the store itself (same number the open endpoint used to return). */
    @Autowired
    private com.agentnotary.app.acta.ActaStore actaStore;

    private HttpResponse<String> getAs(String path, String principal) throws Exception {
        return http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path))
                .header("Authorization", bearer(principal)).GET().build(), HttpResponse.BodyHandlers.ofString());
    }

    private int actaCount() throws Exception {
        return actaStore.all().size();
    }

    private static void assertUnauthenticated(HttpResponse<String> r) {
        assertEquals(401, r.statusCode(), r.body());
        assertTrue(r.body().contains("\"code\":\"API_KEY_REQUIRED\""), r.body());
        assertTrue(r.headers().firstValue("WWW-Authenticate").orElse("").startsWith("Bearer"),
                "a 401 must carry WWW-Authenticate: Bearer");
    }

    @Test
    void noCredential_onMandateCreation_is401_andNothingIsRegistered() throws Exception {
        registerAs(A);
        int before = mandateRegistry.registeredCount();
        assertUnauthenticated(post("/api/mandates", mandate("made-up-vendor"), null));
        assertEquals(before, mandateRegistry.registeredCount(), "the refused request must not register a mandate");
        registerAs(A);
        assertEquals(before + 1, mandateRegistry.registeredCount(), "control: a well-formed request registers one");
    }

    @Test
    void noCredential_onActionIngest_is401_andNoActaIsProduced() throws Exception {
        String mandateId = registerAs(A);
        int before = actaCount();
        assertUnauthenticated(post("/api/actions", action(mandateId), null));
        assertEquals(before, actaCount(), "the acta store must be unchanged");
    }

    @Test
    void wrongOrMalformedCredential_is401_withNoHintOfTheExpectedValue() throws Exception {
        String mandateId = registerAs(A);
        int before = actaCount();
        String wrong = SyntheticTestApiKeys.freshKey();
        HttpResponse<String> onMandate = post("/api/mandates", mandate(A), "Bearer " + wrong);
        HttpResponse<String> onAction = post("/api/actions", action(mandateId), "Bearer " + wrong);
        HttpResponse<String> basic = post("/api/actions", action(mandateId), "Basic " + wrong);
        HttpResponse<String> missing = post("/api/actions", action(mandateId), null);
        for (HttpResponse<String> r : new HttpResponse[] {onMandate, onAction, basic}) {
            assertUnauthenticated(r);
            assertFalse(r.body().contains(wrong), "the 401 must not echo the presented key");
            assertFalse(r.body().contains(SyntheticTestApiKeys.keyFor(apiKeys, A)), "nor any registered key");
            assertEquals(missing.body(), r.body(), "a wrong key and no key must be indistinguishable");
        }
        assertEquals(before, actaCount(), "no acta for a wrong credential");
    }

    /** DOES-NOT-FIRE side: the right key still gets a 201 and a signed acta, exactly as before. */
    @Test
    void rightCredential_is201_withASignedActa() throws Exception {
        String mandateId = registerAs(A);
        int before = actaCount();
        HttpResponse<String> r = post("/api/actions", action(mandateId), bearer(A));
        assertEquals(201, r.statusCode(), r.body());
        assertTrue(r.body().contains("\"actaId\"") && r.body().contains("\"verdicts\""), r.body());
        assertEquals(before + 1, actaCount());
    }

    @Test
    void anActionOnAsMandate_presentedWithBsKey_is404_andNoActa() throws Exception {
        // Round 3 of 2026-09-24 (owner-approved residual): was 403 PRINCIPAL_NOT_BOUND_TO_API_KEY, an existence oracle.
        // The refusal itself is unchanged; its status and body now equal the unknown-id refusal.
        String mandateOfA = registerAs(A);
        int before = actaCount();
        HttpResponse<String> r = post("/api/actions", action(mandateOfA), bearer(B));
        assertEquals(404, r.statusCode(), r.body());
        assertTrue(r.body().contains("\"code\":\"MANDATE_NOT_FOUND\""), r.body());
        assertEquals(before, actaCount(), "a cross-principal action must produce no acta");
    }

    @Test
    void aMandateForA_createdWithBsKey_is403_andNothingIsRegistered() throws Exception {
        registerAs(A);
        int before = mandateRegistry.registeredCount();
        HttpResponse<String> r = post("/api/mandates", mandate(A), bearer(B));
        assertEquals(403, r.statusCode(), r.body());
        assertTrue(r.body().contains("PRINCIPAL_NOT_BOUND_TO_API_KEY"), r.body());
        assertEquals(before, mandateRegistry.registeredCount(), "the refused request must not register a mandate");
        registerAs(A);
        assertEquals(before + 1, mandateRegistry.registeredCount(), "control: a well-formed request registers one");
    }

    @Test
    void anAmendmentOfAsMandate_withBsKey_isRefused_andNoVersion2() throws Exception {
        String mandateOfA = registerAs(A);
        HttpResponse<String> takeover = post("/api/mandates/" + mandateOfA + "/amend", mandate(B, "null"), bearer(B));
        HttpResponse<String> impersonate = post("/api/mandates/" + mandateOfA + "/amend", mandate(A, "null"), bearer(B));
        // Round-3 gate A1 (2026-09-24): the takeover used to be 403, which told B that A's id exists (a missing id is 404).
        // It is now the same 404 MANDATE_NOT_FOUND as a missing id; byte equality is ForeignMandateAmendEqualNotFoundHttpTest.
        assertEquals(404, takeover.statusCode(), takeover.body());
        assertTrue(takeover.body().contains("MANDATE_NOT_FOUND"), takeover.body());
        assertEquals(403, impersonate.statusCode(), impersonate.body());
        HttpResponse<String> versions = getAs("/api/mandates/" + mandateOfA + "/versions", A);
        assertEquals(1, JSON.readTree(versions.body()).size(), "no version 2: " + versions.body());
        HttpResponse<String> ownAmend = post("/api/mandates/" + mandateOfA + "/amend", mandate(A, "null"), bearer(A));
        assertEquals(200, ownAmend.statusCode(), "the owner can still amend: " + ownAmend.body());
    }

    /** The SDK keeps working against the authenticated server, and refuses a keyless write client-side. */
    @Test
    void theSdk_withTheKey_getsAnActa_andWithoutAKey_failsBeforeTheWire() throws Exception {
        String mandateOfA = registerAs(A);
        URI base = URI.create("http://127.0.0.1:" + port);
        com.agentnotary.sdk.FidezClient withKey =
                new com.agentnotary.sdk.FidezClient(base, SyntheticTestApiKeys.keyFor(apiKeys, A));
        com.fasterxml.jackson.databind.JsonNode acta = withKey.submitAction(JSON.readTree(action(mandateOfA)));
        assertTrue(acta.hasNonNull("actaId"), acta.toString());
        int before = actaCount();
        com.agentnotary.sdk.FidezClient noKey = new com.agentnotary.sdk.FidezClient(base, (String) null);
        org.junit.jupiter.api.Assertions.assertThrows(
                com.agentnotary.sdk.FidezClient.FidezMissingCredentialException.class,
                () -> noKey.submitAction(JSON.readTree(action(mandateOfA))));
        assertEquals(before, actaCount());
    }

    /** FLIPPED in round 2 (owner's third fix, 2026-09-24): this used to pin the OPEN read tier. Only the public
     *  key stays open (offline verification); the acta reads need the caller's key. */
    @Test
    void readEndpoints_needTheCallersKey_exceptThePublicKey() throws Exception {
        assertEquals(200, get("/api/notary/public-key").statusCode());
        assertUnauthenticated(get("/api/actas/audit-chain"));
        assertUnauthenticated(get("/api/actas"));
        assertEquals(200, getAs("/api/actas/audit-chain", A).statusCode());
        assertEquals(200, getAs("/api/actas", A).statusCode());
    }
}
