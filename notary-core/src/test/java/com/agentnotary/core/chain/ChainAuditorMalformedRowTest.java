package com.agentnotary.core.chain;

import static com.agentnotary.core.TestFixtures.NOW;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.TestFixtures;
import com.agentnotary.core.acta.ActaBuilder;
import com.agentnotary.core.acta.ActaCanonical;
import com.agentnotary.core.acta.ActaJson;
import com.agentnotary.core.acta.ActaRecord;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.sign.BcMlDsaSigner;
import com.agentnotary.core.verifier.InvariantVerifier;
import java.security.KeyPair;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * OPEN-LIST ITEM R6 of the 2026-09-19 independent verification (coder-disclosed, never executed there
 * because no producer existed): a STORED row holding a string that is not well-formed UTF-16 made
 * {@code ChainAuditor.audit} propagate the {@code IllegalArgumentException} the canonical form throws,
 * instead of answering the question it was asked. An audit is a REPORTING function - a partner, an
 * operator or a future persistence layer calls it to be told whether the chain is intact - and a
 * function that throws where it should say BROKEN turns a detectable tamper into a stack trace, and, in
 * a loop over several chains, into an abort of the whole audit.
 *
 * <p>The producer this test uses is the one a persisted store would have: the record's JSON, rewritten
 * with a JSON escape for a lone surrogate and parsed back - exactly the shape a Postgres row would hand
 * back in Phase 1. The ingest path refuses such a value today (finding N3), so this is about a row that
 * was written before that guard existed, or written by something other than this app.
 *
 * <p>Fires BOTH ways: the same audit on the untouched chain still reports INTACT.
 */
class ChainAuditorMalformedRowTest {

    /** The six ASCII characters {@code \}{@code uD800} - a JSON escape for a lone high surrogate. The
     *  decoder turns it into an unpaired UTF-16 code unit inside the parsed record. */
    private static final String LONE_HIGH_SURROGATE_JSON_ESCAPE = "\\uD800";

    private static List<ActaRecord> buildTwoChainedActas(KeyPair keyPair) {
        BcMlDsaSigner signer = new BcMlDsaSigner(keyPair);
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        long skew = InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS;
        ActaRecord a1 = ActaBuilder.build("acta-1", NOW, null, mandate,
                TestFixtures.event("vendor-a", 4_000L, "USD", NOW), null, null, 4_000L,
                TestFixtures.ledgerEffect(100_000L, 4_000L), skew, ActaCanonical.GENESIS_HASH, 1L, signer);
        ActaRecord a2 = ActaBuilder.build("acta-2", NOW.plusSeconds(1), null, mandate,
                TestFixtures.event("vendor-b", 4_000L, "USD", NOW.plusSeconds(1)), null, null, 8_000L,
                TestFixtures.ledgerEffect(96_000L, 4_000L), skew, a1.hash(), 2L, signer);
        return List.of(a1, a2);
    }

    /** RED at 222bd82: audit threw IllegalArgumentException instead of returning a result at all. */
    @Test
    void aStoredRowWithAnUnpairedSurrogate_isReportedBrokenByName_insteadOfThrowing() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        List<ActaRecord> chain = buildTwoChainedActas(keyPair);

        String json = ActaJson.toJson(chain.get(1));
        String malformedJson = json.replaceFirst("\"agentIntentHash\"\\s*:\\s*\"[^\"]*\"",
                java.util.regex.Matcher.quoteReplacement(
                        "\"agentIntentHash\" : \"broken-" + LONE_HIGH_SURROGATE_JSON_ESCAPE + "\""));
        assertNotEquals(json, malformedJson, "test setup: the row must actually have been made malformed");
        ActaRecord malformedRow = ActaJson.fromJson(malformedJson);
        assertFalse(ActaCanonical.isWellFormedUtf16(malformedRow.event().agentIntentHash()),
                "test setup: the parsed row must hold an unpaired surrogate");

        ChainAuditor.AuditResult result = ChainAuditor.audit(List.of(chain.get(0), malformedRow));

        assertEquals(ChainAuditor.AuditState.BROKEN, result.state());
        assertFalse(result.intact());
        assertEquals(2L, result.brokenAtSeq());
        assertTrue(result.links().get(1).detail().contains(ActaCanonical.MALFORMED_STRING_CODE),
                "the audit must NAME the reason: " + result.links().get(1).detail());
    }

    /** The same with a key supplied, which is what ActaStore.auditChain() does. */
    @Test
    void theSameRow_isReportedBrokenWhenAPublicKeyIsSuppliedToo() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        List<ActaRecord> chain = buildTwoChainedActas(keyPair);

        String malformedJson = ActaJson.toJson(chain.get(1))
                .replaceFirst("\"agentIntentHash\"\\s*:\\s*\"[^\"]*\"",
                        java.util.regex.Matcher.quoteReplacement(
                                "\"agentIntentHash\" : \"broken-" + LONE_HIGH_SURROGATE_JSON_ESCAPE + "\""));
        ActaRecord malformedRow = ActaJson.fromJson(malformedJson);

        ChainAuditor.AuditResult result =
                ChainAuditor.audit(List.of(chain.get(0), malformedRow), keyPair.getPublic().getEncoded());

        assertEquals(ChainAuditor.AuditState.BROKEN, result.state());
        assertTrue(result.links().get(1).detail().contains(ActaCanonical.MALFORMED_STRING_CODE),
                result.links().get(1).detail());
    }

    /** DOES-NOT-FIRE side: the untouched chain still audits INTACT, so the catch cannot be a blanket. */
    @Test
    void theUntouchedChain_stillAuditsIntact() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        List<ActaRecord> chain = buildTwoChainedActas(keyPair);

        ChainAuditor.AuditResult result = ChainAuditor.audit(chain, keyPair.getPublic().getEncoded());

        assertEquals(ChainAuditor.AuditState.INTACT, result.state());
        assertTrue(result.intact());
        assertEquals(2L, result.checkedCount());
    }
}
