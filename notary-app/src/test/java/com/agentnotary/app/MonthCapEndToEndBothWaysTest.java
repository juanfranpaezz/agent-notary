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
import java.time.YearMonth;
import java.time.ZoneId;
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
 * Four-controls Run 3 (manifest AC-3.4 HTTP half, instrument fitness as AC-1.10): N1 over HTTP through the
 * real Spring context with an API key, on the production clock bean. Across one chain the notary's
 * {@code monthTotalMinorIncludingThis} takes several values and {@code MANDATE_RESPECTED} takes both PASS
 * and FAIL[PER_MONTH_MAX_EXCEEDED]; the FAIL acta is answered with the same status as a per-day FAIL and
 * the ledger moved. A malformed month cap is refused at registration with 400. Every mandate request,
 * mandate and acta here is validated against the published schemas.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class MonthCapEndToEndBothWaysTest {

    private static final String BA = "America/Argentina/Buenos_Aires";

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
                "e2e-n1-" + ref);
    }

    private static JsonNode mandateVerdict(JsonNode acta) {
        for (JsonNode v : acta.get("verdicts")) {
            if (InvariantVerifier.MANDATE_RESPECTED.equals(v.get("rule").asText())) {
                return v;
            }
        }
        throw new AssertionError("no MANDATE_RESPECTED verdict in " + acta);
    }

    private static MandateRequest request(String principal, String agent, long perDayMax, Long perMonthMax,
                                          String zone) {
        return new MandateRequest(principal, agent, Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2027-06-01T00:00:00Z"), 1_000_000L, perDayMax, Set.of("USD"), Set.of(), Set.of(),
                null, Set.of(), 10_000_000L, null, null, null, null, perMonthMax, zone);
    }

    @Test
    void monthCap_overHttp_takesBothOutcomes_inOneChain() throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String principal = "acme-e2e-n1-" + suffix;
        // Month cap 1,000,000 in Buenos Aires time; three payments of 400,000 within one run: the third is
        // over the month cap (1,200,000) while each is under the 5,000,000 daily cap.
        JsonNode mandate = registerMandate(principal, request(principal, "agent-" + suffix, 5_000_000L,
                1_000_000L, BA));
        assertEquals(1_000_000L, mandate.get("perMonthMaxMinor").asLong());
        assertEquals(BA, mandate.get("capTimeZone").asText());

        List<JsonNode> chain = new ArrayList<>();
        List<ResponseEntity<String>> responses = new ArrayList<>();
        for (int i = 0; i < 3; i++) {
            ResponseEntity<String> response = post(principal, pay(mandate, "seller-" + i, 400_000L));
            responses.add(response);
            chain.add(FidezSchemas.parse(response.getBody()));
        }

        Set<Long> totals = new HashSet<>();
        Set<String> outcomes = new HashSet<>();
        for (JsonNode acta : chain) {
            assertEquals(ActaCanonical.ACTA_FORMAT_VERSION_V5, acta.get("actaFormatVersion").asText(), acta.toString());
            assertEquals(List.of(), FidezSchemas.violations(FidezSchemas.ACTA, acta), "N1 v5 acta vs schema");
            assertFalse(acta.has("counterpartyNewUnderMandate") || acta.has("rollingWindowTotalMinorIncludingThis"),
                    "N7/N5 not declared");
            totals.add(acta.get("monthTotalMinorIncludingThis").asLong());
            // The key is re-derived here from the acta's own signed receive time, not from the test's clock.
            String expectedKey = YearMonth.from(Instant.parse(acta.get("notaryTimestamp").asText())
                    .atZone(ZoneId.of(BA))) + "@" + BA;
            assertEquals(expectedKey, acta.get("monthPeriodKey").asText());
            JsonNode v = mandateVerdict(acta);
            outcomes.add(v.get("pass").asBoolean() + ":" + v.get("code").asText());
        }
        assertEquals(Set.of(400_000L, 800_000L, 1_200_000L), totals, "the observation must vary across the chain");
        assertTrue(outcomes.contains("true:MANDATE_RESPECTED_OK"), outcomes.toString());
        assertTrue(outcomes.contains("false:" + InvariantVerifier.PER_MONTH_MAX_EXCEEDED), outcomes.toString());

        JsonNode failActa = chain.get(2);
        assertEquals(InvariantVerifier.PER_MONTH_MAX_EXCEEDED, mandateVerdict(failActa).get("code").asText());
        JsonNode effect = failActa.get("ledgerEffect");
        assertEquals(400_000L, effect.get("debitPreBalanceMinor").asLong() - effect.get("debitPostBalanceMinor").asLong());
        assertFalse(failActa.get("signatureBase64").asText().isBlank());

        // Same HTTP status as a per-day FAIL acta (witness mode: no new refusal).
        String principal2 = "acme-e2e-n1day-" + suffix;
        JsonNode dayMandate = registerMandate(principal2, request(principal2, "agent2-" + suffix, 1_000L, null, null));
        ResponseEntity<String> dayResponse = post(principal2, pay(dayMandate, "vendor-day", 1_500L));
        JsonNode dayActa = FidezSchemas.parse(dayResponse.getBody());
        assertEquals("PER_DAY_MAX_EXCEEDED", mandateVerdict(dayActa).get("code").asText());
        assertEquals(ActaCanonical.ACTA_FORMAT_VERSION, dayActa.get("actaFormatVersion").asText());
        assertFalse(dayActa.has("monthTotalMinorIncludingThis") || dayActa.has("monthPeriodKey"));
        assertEquals(dayResponse.getStatusCode(), responses.get(2).getStatusCode());
    }

    @Test
    void malformedMonthCap_refusedAtRegistration_with400_validOneAccepted() {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String principal = "acme-e2e-n1bad-" + suffix;
        ResponseEntity<String> noZone = postMandate(principal, request(principal, "agent-" + suffix, 5_000_000L,
                1_000_000L, null));
        assertEquals(HttpStatus.BAD_REQUEST, noZone.getStatusCode(), String.valueOf(noZone.getBody()));
        ResponseEntity<String> badZone = postMandate(principal, request(principal, "agent-" + suffix, 5_000_000L,
                1_000_000L, "Mars/Olympus_Mons"));
        assertEquals(HttpStatus.BAD_REQUEST, badZone.getStatusCode(), String.valueOf(badZone.getBody()));
        ResponseEntity<String> accepted = postMandate(principal, request(principal, "agent-" + suffix, 5_000_000L,
                1_000_000L, "UTC"));
        assertEquals(HttpStatus.CREATED, accepted.getStatusCode(), String.valueOf(accepted.getBody()));
    }
}
