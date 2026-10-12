package com.agentnotary.app.acta;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.app.auth.ApiKeyRegistry;
import com.agentnotary.app.auth.SyntheticTestApiKeys;
import com.agentnotary.app.keys.NotaryKeyManager;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;

/**
 * P3-F-2 (hackathon plan v6 :43, 2026-10-06): a refusal receipt ingested over HTTP enters the audit chain and moves
 * no money. Given the store before a refusal, when a refusal acta is ingested, then {@code /api/actas/audit-chain}
 * shows {@code intact == true}, {@code state} unchanged, {@code checkedCount} and {@code expectedHeadSeq} each +1,
 * and the four mandate totals (day, rolling, month, counterparty) are unchanged. One test per criterion so each
 * plant of the plan (book refusals, refusal not chained, version revert, ref fingerprint, ingest validation) turns
 * exactly the test it targets red.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = "agent-notary.test-context=refusal-ingest-audit-chain")
class RefusalIngestAuditChainHttpTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final long ATTEMPTED = 750_000L;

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

    @Autowired
    private ActaStore actaStore;

    private final HttpClient http = HttpClient.newHttpClient();

    private HttpResponse<String> send(String path, String jsonOrNull, String principal) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path))
                .header("Authorization", "Bearer " + SyntheticTestApiKeys.keyFor(apiKeys, principal));
        if (jsonOrNull != null) {
            b.header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(jsonOrNull));
        } else {
            b.GET();
        }
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    /** A mandate with all four controls declared (N7, N5, N1, N6) or with none (control-free, N23). */
    private String register(String principal, boolean fourControls) throws Exception {
        String controls = !fourControls ? "" : ",\"newCounterpartyRequiresApproval\":true,\"rollingWindowSeconds\":3600,"
                + "\"rollingWindowMaxMinor\":5000000,\"rollingWindowMaxCount\":50,\"perMonthMaxMinor\":50000000,"
                + "\"capTimeZone\":\"UTC\",\"perCounterpartyMaxMinor\":5000000,\"perCounterpartyPeriod\":\"CALENDAR_MONTH\"";
        HttpResponse<String> r = send("/api/mandates", "{\"principalId\":\"" + principal + "\",\"agentId\":\"agent-refusal\","
                + "\"validFrom\":\"2026-01-01T00:00:00Z\",\"validUntil\":\"2027-01-01T00:00:00Z\","
                + "\"perTransactionMaxMinor\":1000000,\"perDayMaxMinor\":10000000,"
                + "\"allowedCurrencies\":[\"USD\"],\"counterpartyAllowList\":[],\"counterpartyDenyList\":[],"
                + "\"approvalRequiredThresholdMinor\":null,\"openingBalanceMinor\":100000000" + controls + "}", principal);
        assertEquals(201, r.statusCode(), r.body());
        return JSON.readTree(r.body()).get("mandateId").asText();
    }

    private JsonNode pay(String principal, String mandateId, String counterparty, long amount) throws Exception {
        String ref = "pay-" + UUID.randomUUID();
        HttpResponse<String> r = send("/api/actions", "{\"mandateId\":\"" + mandateId + "\",\"mandateVersion\":1,"
                + "\"actionType\":\"pay\",\"counterpartyId\":\"" + counterparty + "\",\"amountMinor\":" + amount
                + ",\"currency\":\"USD\",\"railReference\":\"rail-" + ref + "\",\"agentIntentHash\":\"intent-" + ref
                + "\",\"occurredAt\":\"" + Instant.now() + "\",\"clientActionRef\":\"" + ref + "\"}", principal);
        assertEquals(201, r.statusCode(), r.body());
        return JSON.readTree(r.body());
    }

    private static String refusalBody(String mandateId, String counterparty, String ref, String code, long attempted,
                                      String ledgerEventRef, String occurredAt) {
        return "{\"mandateId\":\"" + mandateId + "\",\"mandateVersion\":1,\"actionType\":\"refusal\","
                + "\"counterpartyId\":\"" + counterparty + "\",\"amountMinor\":0,\"currency\":\"USD\","
                + "\"railReference\":\"proposal-7\",\"agentIntentHash\":\"intent-proposal-7\","
                + "\"occurredAt\":\"" + occurredAt + "\",\"clientActionRef\":\"" + ref + "\","
                + "\"refusal\":{\"code\":\"" + code + "\",\"attemptedAmountMinor\":" + attempted
                + ",\"attemptedAsset\":\"USD\",\"ledgerEventRef\":\"" + ledgerEventRef + "\"}}";
    }

    private JsonNode audit(String principal) throws Exception {
        HttpResponse<String> r = send("/api/actas/audit-chain", null, principal);
        assertEquals(200, r.statusCode(), r.body());
        return JSON.readTree(r.body());
    }

    /** The response IS a signed refusal receipt: v5, the refusal facts as sent, MANDATE_RESPECTED PASS REFUSAL_RECORDED. */
    private static void assertRefusalReceipt(JsonNode acta, String code, long attempted, String ledgerEventRef) {
        assertEquals("agent-notary-acta/v5", acta.path("actaFormatVersion").asText(), "a refusal acta is always v5: " + acta);
        JsonNode refusal = acta.path("refusal");
        assertTrue(refusal.isObject(), "the acta carries the refusal facts: " + acta);
        assertEquals(code, refusal.path("code").asText(), acta.toString());
        assertEquals(attempted, refusal.path("attemptedAmountMinor").asLong(), acta.toString());
        assertEquals("USD", refusal.path("attemptedAsset").asText(), acta.toString());
        assertEquals(ledgerEventRef, refusal.path("ledgerEventRef").asText(), acta.toString());
        boolean recorded = false;
        for (JsonNode v : acta.path("verdicts")) {
            if ("MANDATE_RESPECTED".equals(v.path("rule").asText())) {
                recorded = v.path("pass").asBoolean() && "REFUSAL_RECORDED".equals(v.path("code").asText());
            }
        }
        assertTrue(recorded, "MANDATE_RESPECTED must be PASS REFUSAL_RECORDED: " + acta);
    }

    private static void assertOneMoreLink(JsonNode before, JsonNode after) {
        assertTrue(after.path("intact").asBoolean(), "the chain must stay intact with the refusal appended: " + after);
        assertEquals(before.path("state").asText(), after.path("state").asText(), "state unchanged: " + after);
        assertEquals(before.path("checkedCount").asLong() + 1, after.path("checkedCount").asLong(),
                "checkedCount +1 (the refusal acta is chained): " + before + " -> " + after);
        assertEquals(before.path("expectedHeadSeq").asLong() + 1, after.path("expectedHeadSeq").asLong(),
                "expectedHeadSeq +1: " + before + " -> " + after);
    }

    /** C1: four-control mandate. */
    @Test
    void refusalUnderFourControlMandateIsChainedPlusOnePlusOne() throws Exception {
        String principal = "refusal-corp-c1";
        String mandate = register(principal, true);
        pay(principal, mandate, "vendor-c1", 4000);
        JsonNode before = audit(principal);
        HttpResponse<String> r = send("/api/actions", refusalBody(mandate, "vendor-c1", "proposal:7:refusal:1",
                "OVER_DAILY_CAP", ATTEMPTED, "ledger-evt-c1", Instant.now().toString()), principal);
        assertEquals(201, r.statusCode(), r.body());
        assertRefusalReceipt(JSON.readTree(r.body()), "OVER_DAILY_CAP", ATTEMPTED, "ledger-evt-c1");
        assertOneMoreLink(before, audit(principal));
    }

    /** F-1 (2026-10-06): FidezClient.submitAction checks every outgoing request against the SDK copy of
     *  fidez-action-event-request.schema.json. The refusal body the RUNNING notary accepts (201) must pass that
     *  schema, or SDK users cannot send refusals. The schema's refusal property is checked against this body. */
    @Test
    void aRefusalBodyTheNotaryAcceptsPassesTheSdkRequestSchema() throws Exception {
        String principal = "refusal-corp-f1";
        String mandate = register(principal, false);
        String body = refusalBody(mandate, "vendor-f1", "proposal:7:refusal:f1", "OVER_DAILY_CAP", ATTEMPTED,
                "ledger-evt-f1", Instant.now().toString());
        HttpResponse<String> r = send("/api/actions", body, principal);
        assertEquals(201, r.statusCode(), r.body());
        assertEquals(List.of(), com.agentnotary.sdk.FidezSchemas.violations(
                com.agentnotary.sdk.FidezSchemas.ACTION_EVENT_REQUEST, body), "the accepted refusal body: " + body);
    }

    /** C2: control-free mandate (N23): still v5, still chained, still intact. */
    @Test
    void refusalUnderControlFreeMandateIsV5AndChained() throws Exception {
        String principal = "refusal-corp-c2";
        String mandate = register(principal, false);
        pay(principal, mandate, "vendor-c2", 4000);
        JsonNode before = audit(principal);
        HttpResponse<String> r = send("/api/actions", refusalBody(mandate, "vendor-c2", "proposal:7:refusal:1",
                "COUNTERPARTY_UNVERIFIED", ATTEMPTED, "ledger-evt-c2", Instant.now().toString()), principal);
        assertEquals(201, r.statusCode(), r.body());
        assertRefusalReceipt(JSON.readTree(r.body()), "COUNTERPARTY_UNVERIFIED", ATTEMPTED, "ledger-evt-c2");
        assertOneMoreLink(before, audit(principal));
    }

    /** The store's metered state behind the four totals, read in-process (an oracle independent of any acta). An
     *  empty bucket is a zero total and is skipped, so a refusal to a never-paid counterparty that only creates an
     *  empty bucket is not a change; any booked entry or day total is. */
    @SuppressWarnings("unchecked")
    private String meteredState() throws Exception {
        StringBuilder out = new StringBuilder();
        for (String name : List.of("dayTotalsMinor", "rollingWindowEntries", "counterpartyCapEntries")) {
            java.lang.reflect.Field field = ActaStore.class.getDeclaredField(name);
            field.setAccessible(true);
            Map<String, Object> sorted = new TreeMap<>((Map<String, Object>) field.get(actaStore));
            out.append(name).append('{');
            for (Map.Entry<String, Object> e : sorted.entrySet()) {
                if (e.getValue() instanceof java.util.ArrayDeque<?> deque) {
                    if (deque.isEmpty()) {
                        continue;
                    }
                    out.append(e.getKey()).append('=');
                    for (Object entry : deque) {
                        out.append(Arrays.toString((long[]) entry));
                    }
                } else {
                    out.append(e.getKey()).append('=').append(e.getValue());
                }
                out.append(';');
            }
            out.append('}');
        }
        return out.toString();
    }

    /** C3: the four totals are byte-identical across the refusal, and the next real payment proves it. */
    @Test
    void refusalLeavesTheFourTotalsByteIdentical() throws Exception {
        String principal = "refusal-corp-c3";
        String mandate = register(principal, true);
        pay(principal, mandate, "vendor-c3-paid", 4000);
        String stateBefore = meteredState();
        HttpResponse<String> r = send("/api/actions", refusalBody(mandate, "vendor-c3-refused", "proposal:7:refusal:1",
                "OVER_DAILY_CAP", ATTEMPTED, "ledger-evt-c3", Instant.now().toString()), principal);
        assertEquals(201, r.statusCode(), r.body());
        assertRefusalReceipt(JSON.readTree(r.body()), "OVER_DAILY_CAP", ATTEMPTED, "ledger-evt-c3");
        assertEquals(stateBefore, meteredState(), "a refusal must not change any metered total");

        JsonNode probe = pay(principal, mandate, "vendor-c3-refused", 3000);
        assertEquals(7000L, probe.path("cumulativeDayTotalMinorIncludingThis").asLong(), "day total: " + probe);
        assertEquals(7000L, probe.path("rollingWindowTotalMinorIncludingThis").asLong(), "rolling total: " + probe);
        assertEquals(2, probe.path("rollingWindowCountIncludingThis").asInt(), "rolling count: " + probe);
        assertEquals(7000L, probe.path("monthTotalMinorIncludingThis").asLong(), "month total: " + probe);
        assertEquals(3000L, probe.path("counterpartyPeriodTotalMinorIncludingThis").asLong(),
                "counterparty total: " + probe);
        assertTrue(probe.path("counterpartyNewUnderMandate").asBoolean(),
                "a refusal does not make its counterparty SEEN: " + probe);
    }

    /** C4 (v4:54): own ref per refusal -> 201; a re-used ref with different refusal facts -> 409; exact retry -> same acta. */
    @Test
    void secondRefusalNeedsItsOwnRef() throws Exception {
        String principal = "refusal-corp-c4";
        String mandate = register(principal, true);
        // Given a non-empty store: on an EMPTY chain the state is EMPTY (intact false), so "state unchanged" presumes
        // at least one stored acta, as in the other criteria.
        pay(principal, mandate, "vendor-c4", 4000);
        String occurredAt = Instant.now().toString();
        String first = refusalBody(mandate, "vendor-c4", "proposal:7:refusal:1", "OVER_DAILY_CAP", ATTEMPTED,
                "ledger-evt-c4-1", occurredAt);
        JsonNode a0 = audit(principal);
        HttpResponse<String> r1 = send("/api/actions", first, principal);
        assertEquals(201, r1.statusCode(), r1.body());
        String firstActaId = JSON.readTree(r1.body()).path("actaId").asText();
        JsonNode a1 = audit(principal);
        assertOneMoreLink(a0, a1);

        HttpResponse<String> r2 = send("/api/actions", refusalBody(mandate, "vendor-c4", "proposal:7:refusal:2",
                "OVER_DAILY_CAP", ATTEMPTED, "ledger-evt-c4-2", occurredAt), principal);
        assertEquals(201, r2.statusCode(), r2.body());
        assertRefusalReceipt(JSON.readTree(r2.body()), "OVER_DAILY_CAP", ATTEMPTED, "ledger-evt-c4-2");
        JsonNode a2 = audit(principal);
        assertOneMoreLink(a1, a2);

        HttpResponse<String> reused = send("/api/actions", refusalBody(mandate, "vendor-c4", "proposal:7:refusal:1",
                "OVER_DAILY_CAP", ATTEMPTED, "ledger-evt-c4-3", occurredAt), principal);
        assertEquals(409, reused.statusCode(), reused.body());
        assertEquals("CLIENT_ACTION_REF_REUSED", JSON.readTree(reused.body()).path("code").asText(), reused.body());

        HttpResponse<String> retry = send("/api/actions", first, principal);
        assertEquals(201, retry.statusCode(), retry.body());
        assertEquals(firstActaId, JSON.readTree(retry.body()).path("actaId").asText(), "an exact retry is the same acta");
        JsonNode a3 = audit(principal);
        assertEquals(a2.path("checkedCount").asLong(), a3.path("checkedCount").asLong(), "nothing appended: " + a3);
        assertEquals(a2.path("expectedHeadSeq").asLong(), a3.path("expectedHeadSeq").asLong(), a3.toString());
    }

    /** C5: refusal facts that are not a well-formed refusal are refused by name before anything is posted. */
    @Test
    void malformedRefusalFactsAreA400AndAppendNothing() throws Exception {
        String principal = "refusal-corp-c5";
        String mandate = register(principal, false);
        pay(principal, mandate, "vendor-c5", 4000);
        JsonNode before = audit(principal);
        HttpResponse<String> r = send("/api/actions", refusalBody(mandate, "vendor-c5", "proposal:7:refusal:1",
                "OVER_DAILY_CAP", 0L, "ledger-evt-c5", Instant.now().toString()), principal);
        assertEquals(400, r.statusCode(), r.body());
        assertEquals("REFUSAL_FACTS_MALFORMED", JSON.readTree(r.body()).path("code").asText(), r.body());
        JsonNode after = audit(principal);
        assertEquals(before.path("checkedCount").asLong(), after.path("checkedCount").asLong(), after.toString());
        assertFalse(after.path("expectedHeadSeq").asLong() != before.path("expectedHeadSeq").asLong(), after.toString());
    }

    /**
     * A4 (T-FZ-01, verifier 2026-10-06): an event whose actionType is "refusal" but that carries NO refusal object is
     * refused by name before anything is posted (it would otherwise book its amount as a payment and mint an acta that
     * the format gate now refuses). Both ways: the same body WITH the object is ingested (201).
     */
    @Test
    void aRefusalTypedEventWithoutTheRefusalObjectIsA400AndAppendsNothing() throws Exception {
        String principal = "refusal-corp-a4";
        String mandate = register(principal, false);
        pay(principal, mandate, "vendor-a4", 4000);
        JsonNode before = audit(principal);
        for (long amount : new long[] {0L, 4000L}) {
            com.fasterxml.jackson.databind.node.ObjectNode body = (com.fasterxml.jackson.databind.node.ObjectNode)
                    JSON.readTree(refusalBody(mandate, "vendor-a4", "proposal:7:refusal:a4-" + amount, "OVER_DAILY_CAP",
                            ATTEMPTED, "ledger-evt-a4", Instant.now().toString()));
            body.remove("refusal");
            body.put("amountMinor", amount);
            HttpResponse<String> r = send("/api/actions", body.toString(), principal);
            assertEquals(400, r.statusCode(), "fires (amount " + amount + "): " + r.body());
            JsonNode err = JSON.readTree(r.body());
            assertEquals("REFUSAL_FACTS_MALFORMED", err.path("code").asText(), r.body());
            assertTrue(err.path("message").asText().contains("refusal object"), r.body());
        }
        JsonNode after = audit(principal);
        assertEquals(before.path("checkedCount").asLong(), after.path("checkedCount").asLong(), after.toString());
        assertEquals(before.path("expectedHeadSeq").asLong(), after.path("expectedHeadSeq").asLong(), after.toString());
        HttpResponse<String> ok = send("/api/actions", refusalBody(mandate, "vendor-a4", "proposal:7:refusal:a4-ok",
                "OVER_DAILY_CAP", ATTEMPTED, "ledger-evt-a4", Instant.now().toString()), principal);
        assertEquals(201, ok.statusCode(), "does not fire: the same refusal WITH its object is ingested: " + ok.body());
    }
}
