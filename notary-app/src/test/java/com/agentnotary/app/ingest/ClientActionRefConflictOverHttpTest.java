package com.agentnotary.app.ingest;

import com.agentnotary.app.auth.ApiKeyRegistry;
import com.agentnotary.app.auth.SyntheticTestApiKeys;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.app.keys.NotaryKeyManager;
import java.nio.file.Path;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;

/**
 * OPEN-LIST ITEM R7 of the 2026-09-19 independent verification: the {@code 409} for a re-used
 * {@code clientActionRef} was proven over a real socket only in that verifier's own scratch log; the
 * shipped test was controller-level, so nothing in the SUITE would notice if the status silently
 * reverted to 201 or 400 on the wire. This pins it with {@code TestRestTemplate} against the real
 * Spring stack.
 *
 * <p>Three statuses on one endpoint, so the status cannot be pinned to a constant: {@code 201} for a
 * witnessed action, {@code 409} for a reference re-used with different action content (already true at
 * 222bd82 - this method is a REGRESSION PIN, not a fix), and {@code 409} for a reference re-used with
 * the same action but different EVIDENCE (item R1 - RED at 222bd82, where it was 201 plus the original
 * acta).
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
// A distinct property value = a distinct Spring context cache key, so this class gets its OWN
// ActaStore. Spring reuses one ApplicationContext across every @SpringBootTest with the same
// configuration, and the actas posted here would otherwise be counted by another class's
// audit-chain assertion (measured while building this: NotaryEndToEndTest expected 3 records and
// saw 6). Nothing in the app reads this property.
@org.springframework.test.context.TestPropertySource(
        properties = "agent-notary.test-context=client-action-ref-conflict")
class ClientActionRefConflictOverHttpTest {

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

    private static final String MANDATE_BODY = """
            {"principalId":"http-corp","agentId":"agent-007",
             "validFrom":"2026-01-01T00:00:00Z","validUntil":"2027-01-01T00:00:00Z",
             "perTransactionMaxMinor":1000000,"perDayMaxMinor":10000000,
             "allowedCurrencies":["USD"],"counterpartyAllowList":[],"counterpartyDenyList":[],
             "approvalRequiredThresholdMinor":null,"openingBalanceMinor":100000000}""";

    private ResponseEntity<String> post(String path, String json) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        headers.setBearerAuth(SyntheticTestApiKeys.keyFor(apiKeys, "http-corp"));
        return rest.exchange("http://localhost:" + port + path, HttpMethod.POST,
                new HttpEntity<>(json, headers), String.class);
    }

    private String registerMandate() {
        ResponseEntity<String> response = post("/api/mandates", MANDATE_BODY);
        assertEquals(201, response.getStatusCode().value(), response.getBody());
        String body = response.getBody();
        int at = body.indexOf("\"mandateId\"");
        int open = body.indexOf('"', body.indexOf(':', at)) + 1;
        return body.substring(open, body.indexOf('"', open));
    }

    private static String actionBody(String mandateId, long amountMinor, String ref, String evidence) {
        return "{\"mandateId\":\"" + mandateId + "\",\"mandateVersion\":1,\"actionType\":\"pay\","
                + "\"counterpartyId\":\"vendor-http\",\"amountMinor\":" + amountMinor + ",\"currency\":\"USD\","
                + "\"railReference\":\"rail-http\",\"agentIntentHash\":\"intent-http\","
                + "\"clientActionRef\":\"" + ref + "\"" + evidence + "}";
    }

    private static final String RAIL_CONFIRMATION =
            ",\"railTimestamp\":\"2026-06-01T00:00:00Z\",\"railConfirmation\":{\"railTransactionId\":\"rail-tx-http\","
                    + "\"amountMinor\":3000,\"currency\":\"USD\",\"counterpartyId\":\"vendor-http\"}";

    /** Pin (green at 222bd82): different action content under a used ref is 409 on the wire. */
    @Test
    void aReusedRefWithDifferentActionContent_is409OnTheWire() {
        String mandateId = registerMandate();

        assertEquals(201, post("/api/actions", actionBody(mandateId, 3_000L, "http-idem-1", "")).getStatusCode().value());
        ResponseEntity<String> conflict = post("/api/actions", actionBody(mandateId, 9_999L, "http-idem-1", ""));

        assertEquals(409, conflict.getStatusCode().value(), conflict.getBody());
        assertTrue(conflict.getBody().contains("\"code\":\"CLIENT_ACTION_REF_REUSED\""), conflict.getBody());
    }

    /** RED at 222bd82: this was 201 with the ORIGINAL acta and the confirmation dropped. */
    @Test
    void aReusedRefWithTheSameActionButNewEvidence_is409OnTheWire() {
        String mandateId = registerMandate();

        assertEquals(201, post("/api/actions", actionBody(mandateId, 3_000L, "http-idem-2", "")).getStatusCode().value());
        ResponseEntity<String> conflict =
                post("/api/actions", actionBody(mandateId, 3_000L, "http-idem-2", RAIL_CONFIRMATION));

        assertEquals(409, conflict.getStatusCode().value(), conflict.getBody());
        assertTrue(conflict.getBody().contains("\"code\":\"CLIENT_ACTION_REF_EVIDENCE_DIFFERS\""), conflict.getBody());
    }

    /** DOES-NOT-FIRE side: a fresh reference is still 201 on the same endpoint. */
    @Test
    void aFreshRef_isStill201OnTheWire() {
        String mandateId = registerMandate();

        ResponseEntity<String> created = post("/api/actions", actionBody(mandateId, 3_000L, "http-idem-3", ""));

        assertEquals(201, created.getStatusCode().value(), created.getBody());
        assertTrue(created.getBody().contains("actaId"), created.getBody());
    }
}
