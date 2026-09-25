package com.agentnotary.app.acta;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.app.auth.ApiKeyRegistry;
import com.agentnotary.app.auth.SyntheticTestApiKeys;
import com.agentnotary.app.keys.NotaryKeyManager;
import com.agentnotary.core.acta.ActaRecord;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;

/**
 * Round 3 of 2026-09-24 (round-2 gate residual "audit-chain exposes GLOBAL counters"). {@code GET
 * /api/actas/audit-chain} cut the per-link list to the caller's own actas but returned {@code checkedCount},
 * {@code expectedHeadSeq} and {@code brokenAtSeq} for the WHOLE chain, so any key holder learned the total acta
 * count across principals. Every total is now the caller's own. B witnesses first (its only acta is early in the
 * chain), then A witnesses two; B must not learn the global count. The global count comes from the in-process
 * store, an oracle independent of the endpoint under test. RED at the round-2 tree (B saw the global totals).
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = "agent-notary.test-context=audit-chain-scoped")
class AuditChainScopedToCallerHttpTest {

    private static final String A = "audit-corp-a";
    private static final String B = "audit-corp-b";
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

    private String registerAs(String principal) throws Exception {
        HttpResponse<String> r = send("/api/mandates", "{\"principalId\":\"" + principal + "\",\"agentId\":\"agent-audit\","
                + "\"validFrom\":\"2026-01-01T00:00:00Z\",\"validUntil\":\"2027-01-01T00:00:00Z\","
                + "\"perTransactionMaxMinor\":1000000,\"perDayMaxMinor\":10000000,"
                + "\"allowedCurrencies\":[\"USD\"],\"counterpartyAllowList\":[],\"counterpartyDenyList\":[],"
                + "\"approvalRequiredThresholdMinor\":null,\"openingBalanceMinor\":100000000}", principal);
        assertEquals(201, r.statusCode(), r.body());
        return JSON.readTree(r.body()).get("mandateId").asText();
    }

    /** Returns the chainSeq of the acta the POST handed back. */
    private long submitAs(String principal, String mandateId) throws Exception {
        String ref = "audit-" + UUID.randomUUID();
        HttpResponse<String> r = send("/api/actions", "{\"mandateId\":\"" + mandateId + "\",\"mandateVersion\":1,"
                + "\"actionType\":\"pay\",\"counterpartyId\":\"vendor-audit\",\"amountMinor\":4000,\"currency\":\"USD\","
                + "\"railReference\":\"rail-" + ref + "\",\"agentIntentHash\":\"intent-" + ref + "\","
                + "\"occurredAt\":\"" + Instant.now() + "\",\"clientActionRef\":\"" + ref + "\"}", principal);
        assertEquals(201, r.statusCode(), r.body());
        return JSON.readTree(r.body()).get("chainSeq").asLong();
    }

    @Test
    void everyAuditTotalIsTheCallersOwn() throws Exception {
        long bSeq = submitAs(B, registerAs(B));
        String mandateA = registerAs(A);
        long aSeq1 = submitAs(A, mandateA);
        long aSeq2 = submitAs(A, mandateA);
        long global = actaStore.all().size();
        assertTrue(global >= 3 && bSeq < aSeq1 && aSeq1 < aSeq2, "fixture: B first, then A twice");

        JsonNode b = JSON.readTree(send("/api/actas/audit-chain", null, B).body());
        assertEquals("INTACT", b.get("state").asText(), b.toString());
        assertEquals(1, b.get("links").size(), b.toString());
        assertEquals(1, b.get("checkedCount").asLong(), "B's checkedCount must count only B's actas: " + b);
        assertEquals(bSeq, b.get("expectedHeadSeq").asLong(), "B's head must be B's own newest acta: " + b);
        assertTrue(b.get("brokenAtSeq").isNull(), b.toString());
        assertNotEquals(global, b.get("checkedCount").asLong(), "B must not learn the global acta count");
        assertNotEquals(global, b.get("expectedHeadSeq").asLong(), "B must not learn the global head");

        JsonNode a = JSON.readTree(send("/api/actas/audit-chain", null, A).body());
        assertEquals("INTACT", a.get("state").asText(), a.toString());
        assertEquals(2, a.get("links").size(), a.toString());
        assertEquals(2, a.get("checkedCount").asLong(), "A's checkedCount must count only A's actas: " + a);
        assertEquals(aSeq2, a.get("expectedHeadSeq").asLong(), "A's head must be A's own newest acta: " + a);
    }

    /** Round-3 gate A5: a caller with NO acta gets zero totals, never the whole chain's (gate mutant 3 stayed green). */
    @Test
    void aCallerWithNoActasGetsZeroTotals() throws Exception {
        submitAs("audit-corp-d", registerAs("audit-corp-d"));
        long global = actaStore.all().size();
        assertTrue(global >= 1, "fixture: the chain is not empty");

        JsonNode c = JSON.readTree(send("/api/actas/audit-chain", null, "audit-corp-c-none").body());
        assertEquals(0, c.get("links").size(), c.toString());
        assertEquals(0, c.get("checkedCount").asLong(), "no acta, nothing checked for this caller: " + c);
        assertEquals(0, c.get("expectedHeadSeq").asLong(), "no acta, head 0, not the chain's " + global + ": " + c);
        assertTrue(c.get("brokenAtSeq").isNull(), c.toString());
    }

    /**
     * Round-3 gate A5: a broken link that belongs to ANOTHER principal is not named to the caller ({@code brokenAtSeq}
     * null), while its owner sees it named, which proves the chain really is broken. The break is a record deleted from
     * the middle of the in-memory chain (the next record then fails CHAIN_SEQ_NOT_CONTIGUOUS); it is put back in
     * {@code finally}, so the other tests of this class see an intact chain.
     */
    @Test
    @SuppressWarnings("unchecked")
    void anotherPrincipalsBrokenLinkIsNotNamedToTheCaller() throws Exception {
        String e = "audit-corp-e";
        String f = "audit-corp-f";
        submitAs(e, registerAs(e));
        String mandateF = registerAs(f);
        submitAs(f, mandateF);
        long fSeq2 = submitAs(f, mandateF);
        long fSeq3 = submitAs(f, mandateF);

        java.lang.reflect.Field field = ActaStore.class.getDeclaredField("actas");
        field.setAccessible(true);
        List<ActaRecord> stored = (List<ActaRecord>) field.get(actaStore);
        int index = -1;
        for (int i = 0; i < stored.size(); i++) {
            if (stored.get(i).chainSeq() == fSeq2) {
                index = i;
            }
        }
        assertTrue(index >= 0, "fixture: F's middle acta is in the store");
        ActaRecord removed = stored.remove(index);
        try {
            JsonNode owner = JSON.readTree(send("/api/actas/audit-chain", null, f).body());
            assertEquals("BROKEN", owner.get("state").asText(), "control: the chain must really be broken: " + owner);
            assertEquals(fSeq3, owner.get("brokenAtSeq").asLong(), "control: the owner of the broken link sees it: " + owner);

            JsonNode other = JSON.readTree(send("/api/actas/audit-chain", null, e).body());
            assertEquals("BROKEN", other.get("state").asText(), "the verdict stays the whole chain's: " + other);
            assertTrue(other.get("brokenAtSeq").isNull(), "another principal's broken link must not be named to E: " + other);
        } finally {
            stored.add(index, removed);
        }
        assertEquals("INTACT", JSON.readTree(send("/api/actas/audit-chain", null, e).body()).get("state").asText(),
                "the chain is restored for the other tests");
    }
}
