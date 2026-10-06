package com.agentnotary.core.acta;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.chain.ChainAuditor;
import com.agentnotary.core.model.RefusalFacts;
import com.agentnotary.core.sign.BcMlDsaSigner;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Verifier AMEND 80 finding F-B (2026-10-05): a refusal is well-formed only with a non-null, non-empty code,
 * attemptedAsset and ledgerEventRef - exactly the acta schema's {@code minLength: 1} rule - so Java no longer mints
 * or verifies a receipt the schema rejects. Before this, {@link RefusalFacts#isRefusal} checked only the event shape
 * and attemptedAmountMinor, so ActaBuilder built (and the offline verifier passed) a refusal with no reason code
 * and no ledger reference. The frozen fixture was BUILT AND SIGNED by the 3d87296 builder (public key only).
 */
class RefusalFactsWellFormedTest {

    static List<RefusalFacts> malformedFacts() {
        String code = "PER_TRANSACTION_MAX_EXCEEDED";
        List<RefusalFacts> facts = new ArrayList<>();
        facts.add(new RefusalFacts(null, 1_200_000L, "USD", "ledger-event-42"));
        facts.add(new RefusalFacts("", 1_200_000L, "USD", "ledger-event-42"));
        facts.add(new RefusalFacts(code, 1_200_000L, null, "ledger-event-42"));
        facts.add(new RefusalFacts(code, 1_200_000L, "", "ledger-event-42"));
        facts.add(new RefusalFacts(code, 1_200_000L, "USD", null));
        facts.add(new RefusalFacts(code, 1_200_000L, "USD", ""));
        return facts;
    }

    static Stream<Arguments> mandateTimesMalformedFacts() {
        return Stream.of("control-free", "all-controls")
                .flatMap(which -> malformedFacts().stream().map(f -> Arguments.of(which, f)));
    }

    static ActaRecord build(String which, RefusalFacts facts) {
        if ("control-free".equals(which)) {
            return ActaBuilder.build("acta-refusal-cf", RefusalReceiptActaTest.NOW, null,
                    RefusalReceiptActaTest.controlFreeMandate(), RefusalReceiptActaTest.refusalEvent(), null, null, 0L,
                    RefusalReceiptActaTest.noMovement(), 86_400L, ActaCanonical.GENESIS_HASH, 1L,
                    new BcMlDsaSigner(RefusalReceiptActaTest.KEYS), true, true, "c3".repeat(32),
                    ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, "proposal:p1:refusal:1", null, null, null, null,
                    null, facts);
        }
        return ActaBuilder.build("acta-refusal-k5", RefusalReceiptActaTest.NOW, null,
                RefusalReceiptActaTest.allControlsMandate(), RefusalReceiptActaTest.refusalEvent(), null, null,
                1_200_000L, RefusalReceiptActaTest.noMovement(), 86_400L, ActaCanonical.GENESIS_HASH, 1L,
                new BcMlDsaSigner(RefusalReceiptActaTest.KEYS), true, true, "d4".repeat(32),
                ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, "proposal:p2:refusal:1", Boolean.FALSE, 2_500_000L, 3,
                4_000_000L, 2_600_000L, facts);
    }

    @ParameterizedTest
    @ValueSource(strings = {"control-free", "all-controls"})
    void wellFormedRefusalStillBuildsAsV5(String which) {
        assertTrue(RefusalFacts.isRefusal(RefusalReceiptActaTest.refusalEvent(), RefusalReceiptActaTest.REFUSAL));
        ActaRecord acta = build(which, RefusalReceiptActaTest.REFUSAL);
        assertEquals(ActaCanonical.ACTA_FORMAT_VERSION_V5, acta.actaFormatVersion(), "does not fire: " + which);
        assertNull(ActaCanonical.formatRejectionReasonOrNull(acta), "does not fire: " + which);
    }

    @ParameterizedTest
    @MethodSource("mandateTimesMalformedFacts")
    void builderRefusesARefusalWithoutCodeAssetOrLedgerRef(String which, RefusalFacts facts) {
        IllegalArgumentException refused = assertThrows(IllegalArgumentException.class, () -> build(which, facts),
                "fires: the builder must refuse " + facts + " under the " + which + " mandate");
        assertTrue(refused.getMessage().contains("refusal facts"), refused.getMessage());
        assertFalse(RefusalFacts.isRefusal(RefusalReceiptActaTest.refusalEvent(), facts), "not well-formed: " + facts);
    }

    private static String resource(String name) throws IOException {
        try (InputStream in = RefusalFactsWellFormedTest.class.getClassLoader()
                .getResourceAsStream("refusal-malformed-3d87296/" + name)) {
            assertNotNull(in, "missing fixture " + name);
            return new String(in.readAllBytes(), StandardCharsets.UTF_8).trim();
        }
    }

    /** The F-B receipt the 3d87296 build minted and verified PASS offline: code null, asset "", ledgerEventRef null.
     *  Its signature is genuine, so only the well-formedness rule in the format gate can refuse it. */
    @Test
    void signedMalformedRefusalFromTheOldBuilderIsRefusedOnEveryVerifyPath() throws IOException {
        // 2026-10-06 (explicit-null refusal): ActaJson.fromJson now refuses this frozen file AT PARSE, because the acta
        // schema forbids null at refusal.code and refusal.ledgerEventRef; asserted first (an added refusal path). The
        // record is then loaded with a plain Jackson reader (time module only, the same values), so the format gate,
        // offline verify and chain audit assertions below run unchanged on a record that reaches them another way.
        String json = resource("acta-code-null-asset-empty-ref-null.json");
        IllegalArgumentException parseRefusal = assertThrows(IllegalArgumentException.class,
                () -> ActaJson.fromJson(json), "fires: the parse must refuse the explicit null at refusal.code");
        assertTrue(parseRefusal.getMessage().startsWith("ACTA_JSON_TYPE_MISMATCH")
                && parseRefusal.getMessage().contains("refusal.code"), parseRefusal.getMessage());
        ActaRecord acta = new com.fasterxml.jackson.databind.ObjectMapper()
                .registerModule(new com.fasterxml.jackson.datatype.jsr310.JavaTimeModule())
                .readValue(json, ActaRecord.class);
        byte[] key = Base64.getDecoder().decode(resource("public-key-x509.b64"));
        assertNotNull(acta.refusal(), "fixture guard: the frozen acta carries refusal facts");
        assertNull(acta.refusal().code(), "fixture guard: code null");
        assertEquals("", acta.refusal().attemptedAsset(), "fixture guard: attemptedAsset empty");
        assertNull(acta.refusal().ledgerEventRef(), "fixture guard: ledgerEventRef null");
        assertEquals(ActaCanonical.ACTA_FORMAT_VERSION_V5, acta.actaFormatVersion());

        String gate = ActaCanonical.formatRejectionReasonOrNull(acta);
        assertNotNull(gate, "fires: the format gate must refuse a refusal without code, asset and ledgerEventRef");
        assertTrue(gate.startsWith("ACTA_FORMAT_UNSUPPORTED") && gate.contains("refusal facts"), gate);

        ActaOfflineVerifier.Outcome outcome = ActaOfflineVerifier.verify(acta, key);
        assertFalse(outcome.overallPass(), "fires: offline verify must FAIL the malformed receipt " + outcome);
        assertTrue(outcome.hashIntegrityDetail().startsWith("ACTA_FORMAT_UNSUPPORTED"), outcome.hashIntegrityDetail());

        ChainAuditor.AuditResult chain = ChainAuditor.audit(List.of(acta), key);
        assertFalse(chain.intact(), "fires: the chain audit must refuse the malformed receipt " + chain);
    }
}
