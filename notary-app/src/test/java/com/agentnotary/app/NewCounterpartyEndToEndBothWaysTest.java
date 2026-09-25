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
 * Four-controls Run 1, AC-1.10 (instrument fitness, dec-09): N7 over real HTTP with an API key, in the
 * deployment shape. Across ONE chain the recorded observation {@code counterpartyNewUnderMandate} takes
 * both {@code true} and {@code false}, and APPROVAL_VALID takes both PASS and
 * FAIL[APPROVAL_MISSING_NEW_COUNTERPARTY]. The FAIL acta is emitted with the same HTTP status as a
 * PER_DAY_MAX_EXCEEDED acta, and the shadow ledger moved by its amount (witness mode). Every control-
 * bearing document the system emits here conforms to the current schema set (G6).
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class NewCounterpartyEndToEndBothWaysTest {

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

    private JsonNode registerMandate(String principal, MandateRequest request) throws Exception {
        ResponseEntity<String> response = rest.postForEntity(url("/api/mandates"),
                SyntheticTestApiKeys.authenticated(apiKeys, principal, request), String.class);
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

    private static ActionEventRequest pay(JsonNode mandate, String counterparty, long amount, boolean approved) {
        String ref = UUID.randomUUID().toString();
        String mandateId = mandate.get("mandateId").asText();
        int version = mandate.get("version").asInt();
        Instant now = Instant.now();
        ActionEventRequest.HumanApprovalRequest approval = !approved ? null
                : new ActionEventRequest.HumanApprovalRequest("approval-" + ref, "cfo-1", now.minusSeconds(60),
                        now.plusSeconds(3_600), mandateId, version, counterparty, amount, "USD",
                        "approver-signature-present-not-verified");
        return new ActionEventRequest(mandateId, version, "pay", counterparty, amount, "USD", "rail-" + ref,
                "intent-" + ref, now, null, null, approval, "e2e-n7-" + ref);
    }

    private static JsonNode verdict(JsonNode acta, String rule) {
        for (JsonNode v : acta.get("verdicts")) {
            if (rule.equals(v.get("rule").asText())) {
                return v;
            }
        }
        throw new AssertionError("no " + rule + " verdict in " + acta);
    }

    @Test
    void newCounterparty_overHttp_takesBothOutcomes_inOneChain() throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String principal = "acme-e2e-n7-" + suffix;
        JsonNode mandate = registerMandate(principal, new MandateRequest(principal, "agent-" + suffix,
                Instant.parse("2026-01-01T00:00:00Z"), Instant.parse("2027-06-01T00:00:00Z"), 1_000_000L,
                5_000_000L, Set.of("USD"), Set.of(), Set.of(), null, Set.of("cfo-1"), 10_000_000L, true));
        assertTrue(mandate.get("newCounterpartyRequiresApproval").asBoolean());

        List<JsonNode> chain = new ArrayList<>();
        // 1. USD 1.00 to a never-seen payee, no approval -> recorded FAIL, still emitted and posted.
        ResponseEntity<String> failResponse = post(principal, pay(mandate, "seller-new-7", 100L, false));
        JsonNode failActa = FidezSchemas.parse(failResponse.getBody());
        chain.add(failActa);
        // 2. The same payee with a valid allow-listed approval -> PASS (it was still new).
        chain.add(FidezSchemas.parse(post(principal, pay(mandate, "seller-new-7", 120L, true)).getBody()));
        // 3. Now seen -> an unapproved payment passes, APPROVAL_NOT_REQUIRED.
        chain.add(FidezSchemas.parse(post(principal, pay(mandate, "seller-new-7", 130L, false)).getBody()));

        Set<Boolean> observed = new HashSet<>();
        Set<String> approvalOutcomes = new HashSet<>();
        for (JsonNode acta : chain) {
            assertEquals(ActaCanonical.ACTA_FORMAT_VERSION_V5, acta.get("actaFormatVersion").asText(), acta.toString());
            assertEquals(List.of(), FidezSchemas.violations(FidezSchemas.ACTA, acta), "v5 acta vs schema");
            observed.add(acta.get("counterpartyNewUnderMandate").asBoolean());
            JsonNode approval = verdict(acta, InvariantVerifier.APPROVAL_VALID);
            approvalOutcomes.add(approval.get("pass").asBoolean() + ":" + approval.get("code").asText());
        }
        assertEquals(Set.of(true, false), observed, "the observation must vary across the chain");
        assertTrue(approvalOutcomes.contains("false:" + InvariantVerifier.APPROVAL_MISSING_NEW_COUNTERPARTY),
                approvalOutcomes.toString());
        assertTrue(approvalOutcomes.contains("true:APPROVAL_NOT_REQUIRED"), approvalOutcomes.toString());
        assertTrue(approvalOutcomes.contains("true:APPROVAL_VALID_OK"), approvalOutcomes.toString());

        // Witness mode: the FAIL acta moved the money and carries a signature.
        JsonNode effect = failActa.get("ledgerEffect");
        assertEquals(100L, effect.get("debitPreBalanceMinor").asLong() - effect.get("debitPostBalanceMinor").asLong());
        assertFalse(failActa.get("signatureBase64").asText().isBlank());
        assertTrue(verdict(failActa, InvariantVerifier.MANDATE_RESPECTED).get("pass").asBoolean());

        // Same HTTP status as a PER_DAY_MAX_EXCEEDED acta (control-free mandate, stays v4).
        String principal2 = "acme-e2e-day-" + suffix;
        JsonNode dayMandate = registerMandate(principal2, new MandateRequest(principal2, "agent2-" + suffix,
                Instant.parse("2026-01-01T00:00:00Z"), Instant.parse("2027-06-01T00:00:00Z"), 1_000_000L,
                1_000L, Set.of("USD"), Set.of(), Set.of(), null, Set.of(), 10_000_000L));
        ResponseEntity<String> dayResponse = post(principal2, pay(dayMandate, "vendor-day", 1_500L, false));
        JsonNode dayActa = FidezSchemas.parse(dayResponse.getBody());
        assertEquals("PER_DAY_MAX_EXCEEDED", verdict(dayActa, InvariantVerifier.MANDATE_RESPECTED).get("code").asText());
        assertEquals(ActaCanonical.ACTA_FORMAT_VERSION, dayActa.get("actaFormatVersion").asText());
        assertFalse(dayActa.has("counterpartyNewUnderMandate"));
        assertEquals(dayResponse.getStatusCode(), failResponse.getStatusCode());
    }
}
