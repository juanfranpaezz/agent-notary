package com.agentnotary.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.acta.ActaBuilder;
import com.agentnotary.core.acta.ActaCanonical;
import com.agentnotary.core.acta.ActaJson;
import com.agentnotary.core.acta.ActaRecord;
import com.agentnotary.core.ledger.LedgerAccountRef;
import com.agentnotary.core.ledger.LedgerEffect;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.model.RefusalFacts;
import com.agentnotary.core.sign.BcMlDsaSigner;
import com.agentnotary.core.sign.PublicKeyPemCodec;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Instant;
import java.util.Set;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * P3-F-3, CLI leg (hackathon plan v6 item 8, 2026-10-05): both refusal goldens, built through ActaBuilder inside the
 * test, exit 0 with OVERALL: PASS; a 1-byte flip of refusal.attemptedAmountMinor exits 1 with OVERALL: FAIL. The CLI
 * parse path (ActaJson, with its format gate) is exercised end to end.
 */
class ActaVerifyCliRefusalTest {

    private static final Instant NOW = Instant.parse("2026-10-05T15:00:00Z");
    private static final Instant OCCURRED = Instant.parse("2026-10-05T14:59:30Z");
    private static final Instant FROM = Instant.parse("2026-10-01T00:00:00Z");
    private static final Instant UNTIL = Instant.parse("2026-12-31T00:00:00Z");
    private static final RefusalFacts REFUSAL = new RefusalFacts("PER_TRANSACTION_MAX_EXCEEDED", 1_200_000L, "USD",
            "ledger-event-42");

    private static int runCli(Path acta, Path key, StringBuilder output) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int exit = ActaVerifyCli.run(new String[] {acta.toString(), key.toString()}, new PrintStream(out), System.err);
        output.append(out.toString(StandardCharsets.UTF_8));
        return exit;
    }

    private static ActaRecord golden(String which, KeyPair keys) {
        ActionEventCore event = new ActionEventCore(RefusalFacts.ACTION_TYPE, "seller-a", 0L, "USD", "rail-ref-r",
                "intent-r", OCCURRED);
        LedgerEffect noMovement = new LedgerEffect(LedgerAccountRef.principal("principal-r", "USD"),
                LedgerAccountRef.counterparty("seller-a", "USD"), 5_000_000L, 5_000_000L, 0L, 0L);
        if ("control-free".equals(which)) {
            MandateSnapshot m = new MandateSnapshot("mandate-refusal", 1, "principal-r", 1_000_000L, 1_500_000L,
                    Set.of("USD"), Set.of(), Set.of(), null, Set.of(), FROM, UNTIL);
            return ActaBuilder.build("acta-refusal-cf", NOW, null, m, event, null, null, 0L, noMovement, 86_400L,
                    ActaCanonical.GENESIS_HASH, 1L, new BcMlDsaSigner(keys), true, true, "c3".repeat(32),
                    ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, "proposal:p1:refusal:1", null, null, null, null,
                    null, REFUSAL);
        }
        MandateSnapshot m = new MandateSnapshot("mandate-refusal-k5", 1, "principal-r", 1_000_000L, 5_000_000L,
                Set.of("USD"), Set.of(), Set.of(), null, Set.of(), FROM, UNTIL, Boolean.TRUE, 86_400L, 3_000_000L, 10,
                8_000_000L, "America/Argentina/Buenos_Aires", 2_000_000L, "CALENDAR_MONTH", null);
        return ActaBuilder.build("acta-refusal-k5", NOW, null, m, event, null, null, 1_200_000L, noMovement, 86_400L,
                ActaCanonical.GENESIS_HASH, 1L, new BcMlDsaSigner(keys), true, true, "d4".repeat(32),
                ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, "proposal:p2:refusal:1", Boolean.FALSE, 2_500_000L, 3,
                4_000_000L, 2_600_000L, REFUSAL);
    }

    @ParameterizedTest
    @ValueSource(strings = {"control-free", "all-controls"})
    void refusalGolden_exitsZero_flippedAttemptedAmount_exitsOne(String which, @TempDir Path dir) throws Exception {
        KeyPair keys = BcMlDsaSigner.generateKeyPair();
        ActaRecord acta = golden(which, keys);
        assertEquals(ActaCanonical.ACTA_FORMAT_VERSION_V5, acta.actaFormatVersion());
        Path key = dir.resolve("notary-public.pem");
        Files.writeString(key, PublicKeyPemCodec.encode(BcMlDsaSigner.ALGORITHM, keys.getPublic().getEncoded()));
        String json = ActaJson.toJson(acta);
        Path genuine = dir.resolve("acta-refusal.json");
        Files.writeString(genuine, json);

        StringBuilder okOut = new StringBuilder();
        assertEquals(0, runCli(genuine, key, okOut), "does not fire: genuine " + which + ". " + okOut);
        assertTrue(okOut.toString().contains("OVERALL: PASS"), okOut.toString());

        String edited = json.replace("\"attemptedAmountMinor\" : 1200000", "\"attemptedAmountMinor\" : 1300000");
        assertNotEquals(json, edited);
        Path tampered = dir.resolve("acta-refusal-flipped.json");
        Files.writeString(tampered, edited);
        StringBuilder badOut = new StringBuilder();
        assertEquals(1, runCli(tampered, key, badOut), "fires: flipped " + which + ". " + badOut);
        assertTrue(badOut.toString().contains("OVERALL: FAIL"), badOut.toString());

        // ledgerEventRef is bound ONLY by the signed refusal segment (the verdict detail echoes code/amount/asset).
        String refEdited = json.replace("\"ledgerEventRef\" : \"ledger-event-42\"", "\"ledgerEventRef\" : \"ledger-event-43\"");
        assertNotEquals(json, refEdited);
        Path refTampered = dir.resolve("acta-refusal-ref-flipped.json");
        Files.writeString(refTampered, refEdited);
        StringBuilder refOut = new StringBuilder();
        assertEquals(1, runCli(refTampered, key, refOut), "fires: flipped ledgerEventRef " + which + ". " + refOut);
        assertTrue(refOut.toString().contains("OVERALL: FAIL"), refOut.toString());
    }
}
