package com.agentnotary.app.mandate;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import com.agentnotary.app.auth.ApiKeyRegistry;
import com.agentnotary.app.auth.SyntheticTestApiKeys;
import com.agentnotary.app.keys.NotaryKeyManager;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;

/**
 * Round-3 gate of 2026-09-24, action A1. {@code POST /api/mandates/{id}/amend} answered {@code 403
 * PRINCIPAL_NOT_BOUND_TO_API_KEY} for another principal's mandate and {@code 404} for an id that does not exist, so any
 * key holder could learn whether a mandate id exists (measured by the gate). The two must now be indistinguishable on the
 * wire: same status, byte-identical body, and the same headers, names AND values (only the {@code Date} value is masked,
 * because it is the clock). Three request variants, because the refusal order must not leak either: an amendment for the
 * caller's own principal, a BACKDATED one (which on an owned mandate is a 400), and one naming the owner (impersonation,
 * refused 403 before the id is looked at). Nothing may change on the foreign mandate, and its owner can still amend it.
 * RED at the round-3 tree (403 vs 404).
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = "agent-notary.test-context=foreign-mandate-amend-equal-404")
class ForeignMandateAmendEqualNotFoundHttpTest {

    private static final String A = "amend404-corp-a";
    private static final String B = "amend404-corp-b";
    private static final String MISSING = "mandate-987654";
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

    private HttpResponse<byte[]> send(String path, String jsonOrNull, String principal) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path))
                .header("Authorization", "Bearer " + SyntheticTestApiKeys.keyFor(apiKeys, principal));
        if (jsonOrNull != null) {
            b.header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(jsonOrNull));
        } else {
            b.GET();
        }
        return http.send(b.build(), HttpResponse.BodyHandlers.ofByteArray());
    }

    private static String mandate(String principal, String validFromJson) {
        return "{\"principalId\":\"" + principal + "\",\"agentId\":\"agent-amend404\","
                + "\"validFrom\":" + validFromJson + ",\"validUntil\":\"2027-01-01T00:00:00Z\","
                + "\"perTransactionMaxMinor\":1000000,\"perDayMaxMinor\":10000000,"
                + "\"allowedCurrencies\":[\"USD\"],\"counterpartyAllowList\":[],\"counterpartyDenyList\":[],"
                + "\"approvalRequiredThresholdMinor\":null,\"openingBalanceMinor\":100000000}";
    }

    /** Every header, name AND value, with the one clock-driven value masked. Names are case-insensitive on the wire. */
    private static Map<String, List<String>> headersDateMasked(HttpResponse<byte[]> r) {
        Map<String, List<String>> out = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        r.headers().map().forEach((name, values) -> out.put(name, "date".equalsIgnoreCase(name) ? List.of("<masked>") : values));
        return out;
    }

    private static void assertIndistinguishable(String variant, HttpResponse<byte[]> foreign, HttpResponse<byte[]> missing,
                                                int expectedStatus) {
        String both = variant + ": foreign=" + foreign.statusCode() + " " + new String(foreign.body())
                + " | missing=" + missing.statusCode() + " " + new String(missing.body());
        assertEquals(expectedStatus, missing.statusCode(), both);
        assertEquals(missing.statusCode(), foreign.statusCode(), "same status - " + both);
        assertArrayEquals(missing.body(), foreign.body(), "byte-identical body - " + both);
        assertEquals(headersDateMasked(missing).toString(), headersDateMasked(foreign).toString(),
                "same headers, names and values (Date masked) - " + both);
    }

    @Test
    void amendingAnotherPrincipalsMandateAnswersExactlyLikeAMissingId() throws Exception {
        HttpResponse<byte[]> reg = send("/api/mandates", mandate(A, "\"2026-01-01T00:00:00Z\""), A);
        assertEquals(201, reg.statusCode(), new String(reg.body()));
        String mandateOfA = JSON.readTree(reg.body()).get("mandateId").asText();

        // Variant 1: an amendment for the caller's own principal, effective now.
        HttpResponse<byte[]> foreign = send("/api/mandates/" + mandateOfA + "/amend", mandate(B, "null"), B);
        HttpResponse<byte[]> missing = send("/api/mandates/" + MISSING + "/amend", mandate(B, "null"), B);
        assertIndistinguishable("own principal, effective now", foreign, missing, 404);
        assertEquals("MANDATE_NOT_FOUND", JSON.readTree(foreign.body()).get("code").asText(), new String(foreign.body()));
        assertFalse(new String(foreign.body()).contains(mandateOfA), "the refusal must not echo the id");

        // Variant 2: backdated. On an OWNED mandate this is a 400; the foreign one must still look missing.
        HttpResponse<byte[]> foreignBackdated = send("/api/mandates/" + mandateOfA + "/amend",
                mandate(B, "\"2020-01-01T00:00:00Z\""), B);
        HttpResponse<byte[]> missingBackdated = send("/api/mandates/" + MISSING + "/amend",
                mandate(B, "\"2020-01-01T00:00:00Z\""), B);
        assertIndistinguishable("own principal, backdated", foreignBackdated, missingBackdated, 404);

        // Variant 3: impersonation (the body names the owner). Refused before the id is looked at, for both.
        HttpResponse<byte[]> foreignImpersonate = send("/api/mandates/" + mandateOfA + "/amend", mandate(A, "null"), B);
        HttpResponse<byte[]> missingImpersonate = send("/api/mandates/" + MISSING + "/amend", mandate(A, "null"), B);
        assertIndistinguishable("impersonation", foreignImpersonate, missingImpersonate, 403);

        // Nothing changed on A's mandate, and A can still amend it (and a backdated amendment by A is a 400).
        HttpResponse<byte[]> versions = send("/api/mandates/" + mandateOfA + "/versions", null, A);
        assertEquals(1, JSON.readTree(versions.body()).size(), "no version 2: " + new String(versions.body()));
        HttpResponse<byte[]> ownBackdated = send("/api/mandates/" + mandateOfA + "/amend",
                mandate(A, "\"2020-01-01T00:00:00Z\""), A);
        assertEquals(400, ownBackdated.statusCode(), "control: the backdated variant is a real refusal on an owned "
                + "mandate: " + new String(ownBackdated.body()));
        HttpResponse<byte[]> ownAmend = send("/api/mandates/" + mandateOfA + "/amend", mandate(A, "null"), A);
        assertEquals(200, ownAmend.statusCode(), "the owner can still amend: " + new String(ownAmend.body()));
    }
}
