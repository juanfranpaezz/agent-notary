package com.agentnotary.app.mandate;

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
 * OPEN-LIST ITEM R3 of the 2026-09-19 independent verification (its rows 41 and 42). A malformed field
 * on {@code POST /api/mandates} was refused with a {@code ResponseStatusException}, whose reason Spring
 * hides by default ({@code server.error.include-message=never}), so the wire carried the bare
 * {@code {"timestamp","status":400,"error":"Bad Request","path"}} body and the name
 * {@code INGEST_FIELD_MALFORMED} never reached the client. {@code /api/actions} already answered with
 * {@code {"code","message"}}; this pins the mandate path to the SAME shape, over a real socket.
 *
 * <p>Fires BOTH ways: a well-formed mandate on the same endpoint is still {@code 201}.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
// A distinct property value = a distinct Spring context cache key, so this class gets its OWN
// ActaStore. Spring reuses one ApplicationContext across every @SpringBootTest with the same
// configuration, and the actas posted here would otherwise be counted by another class's
// audit-chain assertion (measured while building this: NotaryEndToEndTest expected 3 records and
// saw 6). Nothing in the app reads this property.
@org.springframework.test.context.TestPropertySource(
        properties = "agent-notary.test-context=mandate-refusal-shape")
class MandateRefusalShapeHttpTest {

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

    /** The six ASCII characters {@code \}{@code uD800}: a JSON escape for a LONE HIGH SURROGATE, which
     *  the server's JSON decoder turns into an unpaired UTF-16 code unit. Sent as an escape on purpose -
     *  a raw surrogate char would be replaced by '?' on the way out and the test would prove nothing. */
    private static final String LONE_HIGH_SURROGATE_JSON = "\\uD800";

    private static final String WELL_FORMED_BODY = """
            {"principalId":"acme-corp","agentId":"agent-007",
             "validFrom":"2026-01-01T00:00:00Z","validUntil":"2027-01-01T00:00:00Z",
             "perTransactionMaxMinor":10000,"perDayMaxMinor":100000,
             "allowedCurrencies":["USD"],"counterpartyAllowList":[],"counterpartyDenyList":[],
             "approvalRequiredThresholdMinor":null,"openingBalanceMinor":1000000}""";

    private ResponseEntity<String> postMandate(String json) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        headers.setBearerAuth(SyntheticTestApiKeys.keyFor(apiKeys, "acme-corp"));
        return rest.exchange("http://localhost:" + port + "/api/mandates", HttpMethod.POST,
                new HttpEntity<>(json, headers), String.class);
    }

    /** RED at 222bd82: status 400 but the body is Spring's default and carries no code. */
    @Test
    void malformedPrincipalId_returnsTheNamedRefusalShapeOnTheWire() {
        ResponseEntity<String> response =
                postMandate(WELL_FORMED_BODY.replace("acme-corp", "acme-" + LONE_HIGH_SURROGATE_JSON));

        assertEquals(400, response.getStatusCode().value());
        String body = response.getBody() == null ? "" : response.getBody();
        assertTrue(body.contains("\"code\":\"INGEST_FIELD_MALFORMED\""),
                "the refusal NAME must be on the wire, in the same {code,message} shape as /api/actions: " + body);
        assertTrue(body.contains("principalId"), "and it must name the field: " + body);
    }

    /** The other refusal on the same path (a principal id that is really an e-mail) gets the shape too. */
    @Test
    void aPrincipalIdThatLooksLikePersonalData_alsoCarriesItsCodeOnTheWire() {
        ResponseEntity<String> response = postMandate(WELL_FORMED_BODY.replace("acme-corp", "someone@example.com"));

        assertEquals(400, response.getStatusCode().value());
        String body = response.getBody() == null ? "" : response.getBody();
        assertTrue(body.contains("\"code\":\""), "a named code, not a bare Spring error body: " + body);
    }

    /** DOES-NOT-FIRE side: a well-formed mandate is still created. */
    @Test
    void aWellFormedMandate_isStillCreated() {
        ResponseEntity<String> response = postMandate(WELL_FORMED_BODY);

        assertEquals(201, response.getStatusCode().value());
        assertTrue(response.getBody() != null && response.getBody().contains("mandateId"), response.getBody());
    }
}
