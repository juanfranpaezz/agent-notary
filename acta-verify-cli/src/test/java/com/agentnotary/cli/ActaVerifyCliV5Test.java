package com.agentnotary.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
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
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Four-controls Run 1 (manifest AC-1.9, CLI half): a genuine v5 acta exits 0 with OVERALL: PASS; the
 *  same file with the recorded N7 observation flipped exits 1 with OVERALL: FAIL. */
class ActaVerifyCliV5Test {

    private static int runCli(Path acta, Path key, StringBuilder output) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int exit = ActaVerifyCli.run(new String[] {acta.toString(), key.toString()}, new PrintStream(out), System.err);
        output.append(out.toString(StandardCharsets.UTF_8));
        return exit;
    }

    @Test
    void genuineV5_exitsZero_flippedObservation_exitsOne(@TempDir Path dir) throws Exception {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        Instant now = Instant.parse("2026-09-25T15:00:00Z");
        MandateSnapshot snapshot = new MandateSnapshot("mandate-cli-v5", 1, "principal-cli", 1_000_000L, 5_000_000L,
                Set.of("USD"), Set.of(), Set.of(), null, Set.of("cfo-1"), Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2027-01-01T00:00:00Z"), true);
        ActaRecord acta = ActaBuilder.build("acta-cli-v5", now, null, snapshot,
                new ActionEventCore("pay", "seller-known", 100L, "USD", "rail-ref", "intent", now), null, null, 100L,
                new LedgerEffect(LedgerAccountRef.principal("principal-cli", "USD"),
                        LedgerAccountRef.counterparty("seller-known", "USD"), 1_000L, 900L, 0L, 100L),
                86_400L, ActaCanonical.GENESIS_HASH, 1L, new BcMlDsaSigner(keyPair), true, true, "d4".repeat(32),
                ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, null, false);
        assertEquals(ActaCanonical.ACTA_FORMAT_VERSION_V5, acta.actaFormatVersion());

        Path key = dir.resolve("notary-public.pem");
        Files.writeString(key, PublicKeyPemCodec.encode(BcMlDsaSigner.ALGORITHM, keyPair.getPublic().getEncoded()));
        String json = ActaJson.toJson(acta);
        Path genuine = dir.resolve("acta-v5.json");
        Files.writeString(genuine, json);

        StringBuilder okOut = new StringBuilder();
        assertEquals(0, runCli(genuine, key, okOut), okOut.toString());
        assertTrue(okOut.toString().contains("OVERALL: PASS"), okOut.toString());

        String flipped = json.replace("\"counterpartyNewUnderMandate\" : false", "\"counterpartyNewUnderMandate\" : true");
        assertNotEquals(json, flipped);
        Path tampered = dir.resolve("acta-v5-flipped.json");
        Files.writeString(tampered, flipped);
        StringBuilder badOut = new StringBuilder();
        assertEquals(1, runCli(tampered, key, badOut), badOut.toString());
        assertTrue(badOut.toString().contains("OVERALL: FAIL"), badOut.toString());
    }

    /** Gate amend 2026-09-25 (AC-1.8): a genuine v4 acta with an added {@code "counterpartyNewUnderMandate" :
     *  null} used to exit 0 with OVERALL: PASS, because the parser dropped the null. It is now refused. */
    @Test
    void v4WithAddedNullControlKey_isRefused_notPass(@TempDir Path dir) throws Exception {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        Instant now = Instant.parse("2026-09-25T15:00:00Z");
        MandateSnapshot snapshot = new MandateSnapshot("mandate-cli-v4", 1, "principal-cli", 1_000_000L, 5_000_000L,
                Set.of("USD"), Set.of(), Set.of(), null, Set.of("cfo-1"), Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2027-01-01T00:00:00Z"), null);
        ActaRecord acta = ActaBuilder.build("acta-cli-v4", now, null, snapshot,
                new ActionEventCore("pay", "seller-known", 100L, "USD", "rail-ref", "intent", now), null, null, 100L,
                new LedgerEffect(LedgerAccountRef.principal("principal-cli", "USD"),
                        LedgerAccountRef.counterparty("seller-known", "USD"), 1_000L, 900L, 0L, 100L),
                86_400L, ActaCanonical.GENESIS_HASH, 1L, new BcMlDsaSigner(keyPair), true, true, "d5".repeat(32),
                ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, null, null);
        assertEquals(ActaCanonical.ACTA_FORMAT_VERSION, acta.actaFormatVersion());

        Path key = dir.resolve("notary-public.pem");
        Files.writeString(key, PublicKeyPemCodec.encode(BcMlDsaSigner.ALGORITHM, keyPair.getPublic().getEncoded()));
        String json = ActaJson.toJson(acta);
        Path genuine = dir.resolve("acta-v4.json");
        Files.writeString(genuine, json);
        StringBuilder okOut = new StringBuilder();
        assertEquals(0, runCli(genuine, key, okOut), "does not fire: the untouched v4 acta. " + okOut);
        assertTrue(okOut.toString().contains("OVERALL: PASS"), okOut.toString());

        String withNullKey = json.replaceFirst("\\{","{ \"counterpartyNewUnderMandate\" : null,");
        assertNotEquals(json, withNullKey);
        Path planted = dir.resolve("acta-v4-null-control-key.json");
        Files.writeString(planted, withNullKey);
        StringBuilder badOut = new StringBuilder();
        int exit = runCli(planted, key, badOut);
        assertEquals(2, exit, "fires: the v4 acta with an added null control key must be refused. " + badOut);
        assertFalse(badOut.toString().contains("OVERALL: PASS"), badOut.toString());
    }
}
