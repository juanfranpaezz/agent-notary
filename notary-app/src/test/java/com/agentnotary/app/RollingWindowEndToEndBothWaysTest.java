package com.agentnotary.app;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.app.auth.ApiKeyRegistry;
import com.agentnotary.app.auth.SyntheticTestApiKeys;
import com.agentnotary.app.ingest.ActionEventRequest;
import com.agentnotary.app.keys.NotaryKeyManager;
import com.agentnotary.core.acta.ActaCanonical;
import com.agentnotary.core.model.MandateRequest;
import com.agentnotary.core.verifier.InvariantVerifier;
import com.agentnotary.sdk.FidezSchemas;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;

/**
 * Four-controls Run 2 (manifest AC-2.7 HTTP half, instrument fitness as AC-1.10): N5 over HTTP through the
 * real Spring context with an API key, on the production clock bean. Across one chain the notary's
 * {@code rollingWindowCountIncludingThis} takes several values and {@code MANDATE_RESPECTED} takes both
 * PASS and FAIL[ROLLING_WINDOW_COUNT_EXCEEDED]; the FAIL acta is answered with the same status as a
 * per-day FAIL and the ledger moved. A malformed window is refused at registration with 400. Every mandate
 * request, mandate and acta here is validated against the published schemas.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class RollingWindowEndToEndBothWaysTest {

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

    @Autowired
    private ObjectMapper springMapper;

    private String url(String path) {
        return "http://localhost:" + port + path;
    }

    private ResponseEntity<String> postMandate(String principal, MandateRequest request) {
        return rest.postForEntity(url("/api/mandates"), SyntheticTestApiKeys.authenticated(apiKeys, principal, request),
                String.class);
    }

    private JsonNode registerMandate(String principal, MandateRequest request) throws Exception {
        ResponseEntity<String> response = postMandate(principal, request);
        assertEquals(HttpStatus.CREATED, response.getStatusCode(), String.valueOf(response.getBody()));
        assertEquals(List.of(), FidezSchemas.violations(FidezSchemas.MANDATE_REQUEST,
                FidezSchemas.parse(springMapper.writeValueAsString(request))), "mandate request vs schema");
        JsonNode mandate = FidezSchemas.parse(response.getBody());
        assertEquals(List.of(), FidezSchemas.violations(FidezSchemas.MANDATE, mandate), "mandate vs schema");
        return mandate;
    }

    private ResponseEntity<String> post(String principal, ActionEventRequest request) {
        return rest.postForEntity(url("/api/actions"), SyntheticTestApiKeys.authenticated(apiKeys, principal, request),
                String.class);
    }

    private static ActionEventRequest pay(JsonNode mandate, String counterparty, long amount) {
        String ref = UUID.randomUUID().toString();
        return new ActionEventRequest(mandate.get("mandateId").asText(), mandate.get("version").asInt(), "pay",
                counterparty, amount, "USD", "rail-" + ref, "intent-" + ref, Instant.now(), null, null, null,
                "e2e-n5-" + ref);
    }

    private static JsonNode mandateVerdict(JsonNode acta) {
        for (JsonNode v : acta.get("verdicts")) {
            if (InvariantVerifier.MANDATE_RESPECTED.equals(v.get("rule").asText())) {
                return v;
            }
        }
        throw new AssertionError("no MANDATE_RESPECTED verdict in " + acta);
    }

    private static MandateRequest request(String principal, String agent, long perDayMax,
                                          Long seconds, Long maxMinor, Integer maxCount) {
        return new MandateRequest(principal, agent, Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2027-06-01T00:00:00Z"), 1_000_000L, perDayMax, Set.of("USD"), Set.of(), Set.of(),
                null, Set.of(), 10_000_000L, null, seconds, maxMinor, maxCount);
    }

    @Test
    void rollingWindow_overHttp_takesBothOutcomes_inOneChain() throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String principal = "acme-e2e-n5-" + suffix;
        // One hour, at most 3 actions and 1,000,000 minor. Four quick payments of 100: the fourth is over
        // the count cap (the whole test runs in far less than an hour of wall-clock time).
        JsonNode mandate = registerMandate(principal, request(principal, "agent-" + suffix, 5_000_000L,
                3_600L, 1_000_000L, 3));
        assertEquals(3_600L, mandate.get("rollingWindowSeconds").asLong());

        List<JsonNode> chain = new ArrayList<>();
        List<ResponseEntity<String>> responses = new ArrayList<>();
        for (int i = 0; i < 4; i++) {
            ResponseEntity<String> response = post(principal, pay(mandate, "seller-" + i, 100L));
            responses.add(response);
            chain.add(FidezSchemas.parse(response.getBody()));
        }

        Set<Integer> counts = new HashSet<>();
        Set<String> outcomes = new HashSet<>();
        for (JsonNode acta : chain) {
            assertEquals(ActaCanonical.ACTA_FORMAT_VERSION_V5, acta.get("actaFormatVersion").asText(), acta.toString());
            assertEquals(List.of(), FidezSchemas.violations(FidezSchemas.ACTA, acta), "N5 v5 acta vs schema");
            assertFalse(acta.has("counterpartyNewUnderMandate"), "N7 not declared");
            counts.add(acta.get("rollingWindowCountIncludingThis").asInt());
            JsonNode v = mandateVerdict(acta);
            outcomes.add(v.get("pass").asBoolean() + ":" + v.get("code").asText());
        }
        assertEquals(Set.of(1, 2, 3, 4), counts, "the observation must vary across the chain");
        assertTrue(outcomes.contains("true:MANDATE_RESPECTED_OK"), outcomes.toString());
        assertTrue(outcomes.contains("false:" + InvariantVerifier.ROLLING_WINDOW_COUNT_EXCEEDED), outcomes.toString());

        JsonNode failActa = chain.get(3);
        assertEquals(InvariantVerifier.ROLLING_WINDOW_COUNT_EXCEEDED, mandateVerdict(failActa).get("code").asText());
        assertEquals(400L, failActa.get("rollingWindowTotalMinorIncludingThis").asLong());
        JsonNode effect = failActa.get("ledgerEffect");
        assertEquals(100L, effect.get("debitPreBalanceMinor").asLong() - effect.get("debitPostBalanceMinor").asLong());
        assertFalse(failActa.get("signatureBase64").asText().isBlank());

        // Same HTTP status as a per-day FAIL acta (witness mode: no new refusal).
        String principal2 = "acme-e2e-n5day-" + suffix;
        JsonNode dayMandate = registerMandate(principal2, request(principal2, "agent2-" + suffix, 1_000L,
                null, null, null));
        ResponseEntity<String> dayResponse = post(principal2, pay(dayMandate, "vendor-day", 1_500L));
        JsonNode dayActa = FidezSchemas.parse(dayResponse.getBody());
        assertEquals("PER_DAY_MAX_EXCEEDED", mandateVerdict(dayActa).get("code").asText());
        assertEquals(ActaCanonical.ACTA_FORMAT_VERSION, dayActa.get("actaFormatVersion").asText());
        assertFalse(dayActa.has("rollingWindowTotalMinorIncludingThis"));
        assertEquals(dayResponse.getStatusCode(), responses.get(3).getStatusCode());
    }

    @Test
    void malformedRollingWindow_refusedAtRegistration_with400_validOneAccepted() {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String principal = "acme-e2e-n5bad-" + suffix;
        ResponseEntity<String> refused = postMandate(principal, request(principal, "agent-" + suffix, 5_000_000L,
                86_400L, null, null));
        assertEquals(HttpStatus.BAD_REQUEST, refused.getStatusCode(), String.valueOf(refused.getBody()));
        ResponseEntity<String> accepted = postMandate(principal, request(principal, "agent-" + suffix, 5_000_000L,
                86_400L, 5_000_000L, null));
        assertEquals(HttpStatus.CREATED, accepted.getStatusCode(), String.valueOf(accepted.getBody()));
    }
}
