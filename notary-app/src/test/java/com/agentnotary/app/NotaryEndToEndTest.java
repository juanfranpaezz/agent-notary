package com.agentnotary.app;

import com.agentnotary.app.auth.ApiKeyRegistry;
import com.agentnotary.app.auth.SyntheticTestApiKeys;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.app.ingest.ActionEventRequest;
import com.agentnotary.app.keys.NotaryKeyManager;
import com.agentnotary.core.acta.ActaRecord;
import com.agentnotary.core.chain.ChainAuditor;
import com.agentnotary.core.model.Mandate;
import com.agentnotary.core.model.MandateRequest;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Set;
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
 * Full-stack, exactly the shape of the beta-1 demo: one mandate, two actions inside limits, a third
 * that violates the per-transaction limit — asserting PASS, PASS, FAIL with the exact rule named, plus
 * the REST retrieval, the chain audit endpoint and the public-key endpoint.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class NotaryEndToEndTest {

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

    // ADDED 2026-09-24 (FIX 1, ingest authentication): every POST now carries the synthetic key bound to
    // the principal it acts for. Nothing else in this test changed.
    @Autowired
    private ApiKeyRegistry apiKeys;

    private String baseUrl() {
        return "http://localhost:" + port;
    }

    @Test
    void demoShapedFlow_twoActionsPass_thirdViolatesPerTransactionLimit() {
        MandateRequest mandateRequest = new MandateRequest("acme-corp", "agent-007",
                Instant.parse("2026-01-01T00:00:00Z"), Instant.parse("2027-01-01T00:00:00Z"),
                10_000L, 25_000L, Set.of("USD"), Set.of(), Set.of("blocked-vendor"), null, 100_000L);

        ResponseEntity<Mandate> mandateResponse = rest.postForEntity(baseUrl() + "/api/mandates", SyntheticTestApiKeys.authenticated(apiKeys, "acme-corp", mandateRequest), Mandate.class);
        assertEquals(HttpStatus.CREATED, mandateResponse.getStatusCode());
        Mandate mandate = mandateResponse.getBody();
        assertNotNull(mandate);

        ActaRecord acta1 = submit(mandate, "vendor-a", 4_000L);
        ActaRecord acta2 = submit(mandate, "vendor-b", 4_000L);
        ActaRecord acta3 = submit(mandate, "vendor-c", 15_000L);

        assertTrue(acta1.allPass(), acta1.verdicts().toString());
        assertTrue(acta2.allPass(), acta2.verdicts().toString());
        assertFalse(acta3.allPass());
        assertEquals(List.of("MANDATE_RESPECTED"), acta3.failingRules());
        String detail = acta3.verdicts().stream().filter(v -> v.rule().equals("MANDATE_RESPECTED"))
                .findFirst().orElseThrow().detail();
        assertTrue(detail.contains("PER_TRANSACTION_MAX_EXCEEDED"), detail);

        ActaRecord fetched = rest.exchange(baseUrl() + "/api/actas/" + acta1.actaId(), org.springframework.http.HttpMethod.GET,
                new org.springframework.http.HttpEntity<>(SyntheticTestApiKeys.jsonHeadersFor(apiKeys, "acme-corp")), ActaRecord.class).getBody();
        assertEquals(acta1, fetched);

        ResponseEntity<ChainAuditor.AuditResult> audit = rest.exchange(
                baseUrl() + "/api/actas/audit-chain", org.springframework.http.HttpMethod.GET,
                new org.springframework.http.HttpEntity<>(SyntheticTestApiKeys.jsonHeadersFor(apiKeys, "acme-corp")), ChainAuditor.AuditResult.class);
        assertNotNull(audit.getBody());
        assertTrue(audit.getBody().intact());
        assertEquals(3, audit.getBody().checkedCount());

        String pem = rest.getForObject(baseUrl() + "/api/notary/public-key", String.class);
        assertTrue(pem.contains("BEGIN AGENT NOTARY PUBLIC KEY"));
        assertTrue(pem.contains("ML-DSA-65"));
    }

    @Test
    void amend_createsVersion2_oldActionsStillReferenceVersion1() {
        MandateRequest v1Request = new MandateRequest("acme-corp", "agent-008",
                Instant.parse("2026-01-01T00:00:00Z"), Instant.parse("2027-01-01T00:00:00Z"),
                10_000L, 25_000L, Set.of("USD"), Set.of(), Set.of(), null, 100_000L);
        Mandate v1 = rest.postForObject(baseUrl() + "/api/mandates", SyntheticTestApiKeys.authenticated(apiKeys, "acme-corp", v1Request), Mandate.class);

        // FIXTURE CHANGED 2026-09-17 20:25 (open item O7), not an assertion change: an AMENDMENT's
        // validFrom is now null = "effective at the amendment instant". The hard-coded 2026-01-01 value
        // is a BACKDATED amendment, which amend() now refuses by name (MANDATE_AMENDMENT_BACKDATED,
        // HTTP 400) because it would close v1 eight months in the past and overlap the two versions.
        MandateRequest v2Request = new MandateRequest("acme-corp", "agent-008",
                null, Instant.parse("2027-01-01T00:00:00Z"),
                20_000L, 25_000L, Set.of("USD"), Set.of(), Set.of(), null, 100_000L);
        Mandate v2 = rest.postForObject(baseUrl() + "/api/mandates/" + v1.mandateId() + "/amend", SyntheticTestApiKeys.authenticated(apiKeys, "acme-corp", v2Request), Mandate.class);

        assertEquals(2, v2.version());
        assertEquals(1, v2.previousVersion());

        Mandate reloadedV1 = rest.exchange(baseUrl() + "/api/mandates/" + v1.mandateId() + "/versions/1", org.springframework.http.HttpMethod.GET,
                new org.springframework.http.HttpEntity<>(SyntheticTestApiKeys.jsonHeadersFor(apiKeys, "acme-corp")), Mandate.class).getBody();
        assertEquals(10_000L, reloadedV1.perTransactionMaxMinor());
    }

    private ActaRecord submit(Mandate mandate, String counterparty, long amountMinor) {
        ActionEventRequest req = new ActionEventRequest(mandate.mandateId(), mandate.version(), "pay", counterparty,
                amountMinor, "USD", "rail-ref-1", "intent-hash-x", Instant.now(), null, null, null);
        return rest.postForObject(baseUrl() + "/api/actions", SyntheticTestApiKeys.authenticated(apiKeys, "acme-corp", req), ActaRecord.class);
    }
}
