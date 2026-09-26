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
import com.agentnotary.core.model.MandateSnapshot;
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
 * Four-controls Run 4 (manifest AC-4.4 HTTP half, instrument fitness as AC-1.10): N6 over HTTP through the
 * real Spring context with an API key, on the production clock bean. Across one chain the notary's
 * {@code counterpartyPeriodTotalMinorIncludingThis} takes several values and {@code MANDATE_RESPECTED} takes both
 * PASS and FAIL[PER_COUNTERPARTY_MAX_EXCEEDED]; the FAIL acta is answered with the same status as a per-day FAIL
 * and the ledger moved. A malformed per-counterparty cap is refused at registration with 400. Every mandate
 * request, mandate and acta here is validated against the published schemas. Residual: if the run straddles a
 * Buenos Aires month boundary the calendar totals restart mid-test (the key is re-derived per acta below).
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class CounterpartyCapEndToEndBothWaysTest {

    private static final String BA = "America/Argentina/Buenos_Aires";
    private static final String CAL = MandateSnapshot.PER_COUNTERPARTY_PERIOD_CALENDAR_MONTH;
    private static final String ROL = MandateSnapshot.PER_COUNTERPARTY_PERIOD_ROLLING;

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
                "e2e-n6-" + ref);
    }

    private static JsonNode mandateVerdict(JsonNode acta) {
        for (JsonNode v : acta.get("verdicts")) {
            if (InvariantVerifier.MANDATE_RESPECTED.equals(v.get("rule").asText())) {
                return v;
            }
        }
        throw new AssertionError("no MANDATE_RESPECTED verdict in " + acta);
    }

    private static MandateRequest request(String principal, String agent, long perDayMax, String zone, Long cpMax,
                                          String cpPeriod, Long cpSeconds) {
        return new MandateRequest(principal, agent, Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2027-06-01T00:00:00Z"), 1_000_000L, perDayMax, Set.of("USD"), Set.of(), Set.of(),
                null, Set.of(), 10_000_000L, null, null, null, null, null, zone, cpMax, cpPeriod, cpSeconds);
    }

    @Test
    void counterpartyCap_overHttp_takesBothOutcomes_inOneChain() throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String principal = "acme-e2e-n6-" + suffix;
        // Per-counterparty cap 1,000,000 per Buenos Aires calendar month; three payments of 400,000 to seller-d4
        // (two spellings) with one to another payee in between: the third to seller-d4 is over (1,200,000).
        JsonNode mandate = registerMandate(principal, request(principal, "agent-" + suffix, 5_000_000L, BA,
                1_000_000L, CAL, null));
        assertEquals(1_000_000L, mandate.get("perCounterpartyMaxMinor").asLong());
        assertEquals(CAL, mandate.get("perCounterpartyPeriod").asText());
        assertFalse(mandate.has("perMonthMaxMinor"));

        String[] payees = {"seller-d4", "seller-e5", "Seller-D4", "seller-d4"};
        List<JsonNode> chain = new ArrayList<>();
        List<ResponseEntity<String>> responses = new ArrayList<>();
        for (String payee : payees) {
            ResponseEntity<String> response = post(principal, pay(mandate, payee, 400_000L));
            responses.add(response);
            chain.add(FidezSchemas.parse(response.getBody()));
        }

        Set<Long> totals = new HashSet<>();
        Set<String> outcomes = new HashSet<>();
        for (JsonNode acta : chain) {
            assertEquals(ActaCanonical.ACTA_FORMAT_VERSION_V5, acta.get("actaFormatVersion").asText(), acta.toString());
            assertEquals(List.of(), FidezSchemas.violations(FidezSchemas.ACTA, acta), "N6 v5 acta vs schema");
            assertFalse(acta.has("monthTotalMinorIncludingThis") || acta.has("rollingWindowTotalMinorIncludingThis"),
                    "N1/N5 not declared");
            totals.add(acta.get("counterpartyPeriodTotalMinorIncludingThis").asLong());
            String expectedKey = YearMonth.from(Instant.parse(acta.get("notaryTimestamp").asText())
                    .atZone(ZoneId.of(BA))) + "@" + BA;
            assertEquals(expectedKey, acta.get("counterpartyPeriodKey").asText());
            JsonNode v = mandateVerdict(acta);
            outcomes.add(v.get("pass").asBoolean() + ":" + v.get("code").asText());
        }
        assertEquals(Set.of(400_000L, 800_000L, 1_200_000L), totals, "the observation must vary across the chain");
        assertEquals(400_000L, chain.get(1).get("counterpartyPeriodTotalMinorIncludingThis").asLong(), "other payee");
        assertTrue(outcomes.contains("true:MANDATE_RESPECTED_OK"), outcomes.toString());
        assertTrue(outcomes.contains("false:" + InvariantVerifier.PER_COUNTERPARTY_MAX_EXCEEDED), outcomes.toString());

        JsonNode failActa = chain.get(3);
        assertEquals(InvariantVerifier.PER_COUNTERPARTY_MAX_EXCEEDED, mandateVerdict(failActa).get("code").asText());
        JsonNode effect = failActa.get("ledgerEffect");
        assertEquals(400_000L, effect.get("debitPreBalanceMinor").asLong() - effect.get("debitPostBalanceMinor").asLong());
        assertFalse(failActa.get("signatureBase64").asText().isBlank());

        // Same HTTP status as a per-day FAIL acta (witness mode: no new refusal).
        String principal2 = "acme-e2e-n6day-" + suffix;
        JsonNode dayMandate = registerMandate(principal2, request(principal2, "agent2-" + suffix, 1_000L, null, null,
                null, null));
        ResponseEntity<String> dayResponse = post(principal2, pay(dayMandate, "vendor-day", 1_500L));
        JsonNode dayActa = FidezSchemas.parse(dayResponse.getBody());
        assertEquals("PER_DAY_MAX_EXCEEDED", mandateVerdict(dayActa).get("code").asText());
        assertEquals(ActaCanonical.ACTA_FORMAT_VERSION, dayActa.get("actaFormatVersion").asText());
        assertFalse(dayActa.has("counterpartyPeriodTotalMinorIncludingThis") || dayActa.has("counterpartyPeriodKey"));
        assertEquals(dayResponse.getStatusCode(), responses.get(3).getStatusCode());
    }

    @Test
    void malformedCounterpartyCap_refusedAtRegistration_with400_validOnesAccepted() throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String principal = "acme-e2e-n6bad-" + suffix;
        ResponseEntity<String> noPeriod = postMandate(principal, request(principal, "agent-" + suffix, 5_000_000L,
                null, 1_000_000L, null, null));
        assertEquals(HttpStatus.BAD_REQUEST, noPeriod.getStatusCode(), String.valueOf(noPeriod.getBody()));
        ResponseEntity<String> calendarNoZone = postMandate(principal, request(principal, "agent-" + suffix,
                5_000_000L, null, 1_000_000L, CAL, null));
        assertEquals(HttpStatus.BAD_REQUEST, calendarNoZone.getStatusCode(), String.valueOf(calendarNoZone.getBody()));
        ResponseEntity<String> rollingTooLong = postMandate(principal, request(principal, "agent-" + suffix,
                5_000_000L, null, 1_000_000L, ROL, 2_678_401L));
        assertEquals(HttpStatus.BAD_REQUEST, rollingTooLong.getStatusCode(), String.valueOf(rollingTooLong.getBody()));

        JsonNode rolling = registerMandate(principal, request(principal, "agent-" + suffix, 5_000_000L, null,
                1_000_000L, ROL, 2_592_000L));
        assertEquals(2_592_000L, rolling.get("perCounterpartyRollingSeconds").asLong());
    }
}
