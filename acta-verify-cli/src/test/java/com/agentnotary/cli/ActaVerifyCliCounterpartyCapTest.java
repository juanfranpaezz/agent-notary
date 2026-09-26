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

/** Four-controls Run 4 (manifest AC-4.4, CLI half): a genuine N6 v5 acta exits 0 with OVERALL: PASS; the
 *  same file with {@code counterpartyPeriodTotalMinorIncludingThis} edited exits 1 with OVERALL: FAIL. */
class ActaVerifyCliCounterpartyCapTest {

    private static int runCli(Path acta, Path key, StringBuilder output) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int exit = ActaVerifyCli.run(new String[] {acta.toString(), key.toString()}, new PrintStream(out), System.err);
        output.append(out.toString(StandardCharsets.UTF_8));
        return exit;
    }

    @Test
    void genuineCounterpartyCapV5_exitsZero_editedTotal_exitsOne(@TempDir Path dir) throws Exception {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        Instant now = Instant.parse("2026-09-17T15:00:00Z");
        MandateSnapshot snapshot = new MandateSnapshot("mandate-cli-n6", 1, "principal-cli", 5_000_000L, 5_000_000L,
                Set.of("USD"), Set.of(), Set.of(), null, Set.of(), Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2027-01-01T00:00:00Z"), null, null, null, null, null,
                "America/Argentina/Buenos_Aires", 2_000_000L, "CALENDAR_MONTH", null);
        ActaRecord acta = ActaBuilder.build("acta-cli-n6", now, null, snapshot,
                new ActionEventCore("pay", "seller-a", 4_000_000L, "USD", "rail-ref", "intent", now), null, null,
                4_000_000L, new LedgerEffect(LedgerAccountRef.principal("principal-cli", "USD"),
                        LedgerAccountRef.counterparty("seller-a", "USD"), 100_000_000L, 96_000_000L, 0L, 4_000_000L),
                86_400L, ActaCanonical.GENESIS_HASH, 1L, new BcMlDsaSigner(keyPair), true, true, "b8".repeat(32),
                ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, null, null, null, null, null, 1_600_000L);
        assertEquals(ActaCanonical.ACTA_FORMAT_VERSION_V5, acta.actaFormatVersion());

        Path key = dir.resolve("notary-public.pem");
        Files.writeString(key, PublicKeyPemCodec.encode(BcMlDsaSigner.ALGORITHM, keyPair.getPublic().getEncoded()));
        String json = ActaJson.toJson(acta);
        Path genuine = dir.resolve("acta-n6.json");
        Files.writeString(genuine, json);

        StringBuilder okOut = new StringBuilder();
        assertEquals(0, runCli(genuine, key, okOut), "does not fire: the genuine acta. " + okOut);
        assertTrue(okOut.toString().contains("OVERALL: PASS"), okOut.toString());

        // The attack on the record: raise (or lower) the recorded per-counterparty total after signing.
        String edited = json.replace("\"counterpartyPeriodTotalMinorIncludingThis\" : 1600000",
                "\"counterpartyPeriodTotalMinorIncludingThis\" : 2400000");
        assertNotEquals(json, edited);
        Path tampered = dir.resolve("acta-n6-edited-total.json");
        Files.writeString(tampered, edited);
        StringBuilder badOut = new StringBuilder();
        assertEquals(1, runCli(tampered, key, badOut), "fires: the edited total. " + badOut);
        assertTrue(badOut.toString().contains("OVERALL: FAIL"), badOut.toString());
    }
}
