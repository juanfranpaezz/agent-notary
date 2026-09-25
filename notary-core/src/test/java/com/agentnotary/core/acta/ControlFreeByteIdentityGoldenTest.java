package com.agentnotary.core.acta;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.fail;

import com.agentnotary.core.ledger.LedgerAccountRef;
import com.agentnotary.core.ledger.LedgerEffect;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.HumanApproval;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.sign.NotarySigner;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.Set;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * AC-0.1 of the four-controls manifest (dec-189, 2026-09-25): the BYTE-IDENTITY GUARD for every acta
 * whose mandate declares none of the new control fields.
 *
 * <p>The golden files under {@code src/test/resources/golden/control-free-acta-v4/} were produced by
 * THIS test at agent-notary HEAD e22e208 (before any control code existed) and committed alone. Every
 * later change must leave, for a control-free mandate: the format version, the canonical facts string,
 * the canonical verdicts string, the sealed hash, the signature message, and the full
 * {@link ActaJson#toJson} output byte for byte identical. A mismatch fails and writes the actual output
 * to {@code target/golden-actual/} for a diff. There is NO write mode: a missing golden file is a failure.
 *
 * <p>Determinism: fixed salt, fixed notary timestamp, fixed previous hash, fixed acta id, and a
 * deterministic test signer (signature = SHA-256 of the signature message, fixed public key string).
 * The real ML-DSA signer may be hedged (manifest probe U2), so it is not used here; the fake signer
 * still pins the signature DOMAIN, because its output is a function of {@code signatureMessage}.
 */
class ControlFreeByteIdentityGoldenTest {

    private static final String SALT = "a1".repeat(32);
    private static final String PREVIOUS_HASH = "b2".repeat(32);
    private static final Instant NOW = Instant.parse("2026-09-25T15:00:00Z");
    private static final Instant OCCURRED = Instant.parse("2026-09-25T14:59:30Z");

    /** Deterministic stand-in signer: the "signature" is the SHA-256 hex of the exact signed message. */
    static final NotarySigner FIXED_SIGNER = new NotarySigner() {
        @Override
        public String algorithm() {
            return "ML-DSA-65";
        }

        @Override
        public String publicKeyBase64() {
            return "RklYRUQtVEVTVC1QVUJMSUMtS0VZ";
        }

        @Override
        public byte[] sign(byte[] message) {
            return ActaCanonical.sha256Hex(new String(message, StandardCharsets.UTF_8))
                    .getBytes(StandardCharsets.UTF_8);
        }

        @Override
        public boolean verify(byte[] message, byte[] signature, byte[] publicKeyX509Encoded) {
            return Arrays.equals(sign(message), signature);
        }
    };

    static MandateSnapshot snapshot(Long approvalThreshold) {
        return new MandateSnapshot("mandate-golden", 1, "principal-golden", 1_000_000L, 1_500_000L,
                Set.of("USD"), Set.of("seller-a"), Set.of("seller-blocked"), approvalThreshold,
                Set.of("approver-1"), Instant.parse("2026-09-01T00:00:00Z"), Instant.parse("2026-12-31T00:00:00Z"));
    }

    static ActionEventCore event(String type, String counterparty, long amount) {
        return new ActionEventCore(type, counterparty, amount, "USD", "rail-ref-1", "intent-hash-1", OCCURRED);
    }

    static LedgerEffect paymentEffect(String counterparty, long amount) {
        return new LedgerEffect(LedgerAccountRef.principal("principal-golden", "USD"),
                LedgerAccountRef.counterparty(counterparty, "USD"), 5_000_000L, 5_000_000L - amount, 0L, amount);
    }

    static ActaRecord build(String fixture) {
        switch (fixture) {
            case "pass":
                return ActaBuilder.build("acta-golden-pass", NOW, null, snapshot(null),
                        event("payment", "seller-a", 100L), null, null, 100L, paymentEffect("seller-a", 100L),
                        86_400L, PREVIOUS_HASH, 7L, FIXED_SIGNER, true, true, SALT,
                        ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, null);
            case "per-transaction-max-exceeded":
                return ActaBuilder.build("acta-golden-ptx", NOW, null, snapshot(null),
                        event("payment", "seller-a", 1_200_000L), null, null, 1_200_000L,
                        paymentEffect("seller-a", 1_200_000L), 86_400L, PREVIOUS_HASH, 8L, FIXED_SIGNER, true, true,
                        SALT, ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, "client-ref-ptx");
            case "per-day-max-exceeded":
                return ActaBuilder.build("acta-golden-pday", NOW, null, snapshot(null),
                        event("payment", "seller-a", 900_000L), null, null, 1_800_000L,
                        paymentEffect("seller-a", 900_000L), 86_400L, PREVIOUS_HASH, 9L, FIXED_SIGNER, true, true,
                        SALT, ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, null);
            case "approval-required-pass": {
                HumanApproval approval = new HumanApproval("approval-g1", "approver-1",
                        Instant.parse("2026-09-25T14:00:00Z"), Instant.parse("2026-09-25T18:00:00Z"),
                        "mandate-golden", 1, "seller-a", 500_000L, "USD", "c2lnbmF0dXJlLWJ5dGVz");
                return ActaBuilder.build("acta-golden-appr", NOW, null, snapshot(200_000L),
                        event("payment", "seller-a", 500_000L), null, approval, 500_000L,
                        paymentEffect("seller-a", 500_000L), 86_400L, PREVIOUS_HASH, 10L, FIXED_SIGNER, true, true,
                        SALT, ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, null);
            }
            case "approval-missing":
                return ActaBuilder.build("acta-golden-nappr", NOW, null, snapshot(200_000L),
                        event("payment", "seller-a", 500_000L), null, null, 500_000L,
                        paymentEffect("seller-a", 500_000L), 86_400L, PREVIOUS_HASH, 11L, FIXED_SIGNER, true, true,
                        SALT, ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, null);
            case "refund":
                return ActaBuilder.build("acta-golden-refund", NOW, null, snapshot(null),
                        event("refund", "seller-a", 300L), null, null, 300L,
                        new LedgerEffect(LedgerAccountRef.counterparty("seller-a", "USD"),
                                LedgerAccountRef.principal("principal-golden", "USD"), 1_000L, 700L,
                                4_000_000L, 4_000_300L),
                        86_400L, PREVIOUS_HASH, 12L, FIXED_SIGNER, true, true, SALT,
                        ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, null);
            default:
                throw new IllegalArgumentException(fixture);
        }
    }

    static String render(ActaRecord acta) {
        return "FORMAT\n" + acta.actaFormatVersion()
                + "\nFACTS\n" + ActaCanonical.canonicalFacts(acta)
                + "\nVERDICTS\n" + ActaCanonical.canonicalVerdicts(acta.verdicts())
                + "\nSEALED\n" + acta.hash()
                + "\nSIGNATURE_MESSAGE\n" + new String(ActaCanonical.signatureMessage(acta.hash()), StandardCharsets.UTF_8)
                + "\nSIGNATURE\n" + acta.signatureBase64()
                + "\nJSON\n" + ActaJson.toJson(acta) + "\n";
    }

    @ParameterizedTest
    @ValueSource(strings = {"pass", "per-transaction-max-exceeded", "per-day-max-exceeded",
            "approval-required-pass", "approval-missing", "refund"})
    void controlFreeActaIsByteIdenticalToTheGolden(String fixture) throws IOException {
        ActaRecord acta = build(fixture);
        assertNotNull(acta);
        // The stand-in signature is what the JSON carries, so the JSON also pins the signature domain.
        assertEquals(Base64.getEncoder().encodeToString(FIXED_SIGNER.sign(ActaCanonical.signatureMessage(acta.hash()))),
                acta.signatureBase64());
        String actual = render(acta);
        String resource = "/golden/control-free-acta-v4/" + fixture + ".golden.txt";
        String expected;
        try (InputStream in = getClass().getResourceAsStream(resource)) {
            expected = in == null ? null : new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
        // LINE SEPARATORS ONLY: ActaJson pretty-prints with the platform line separator (Jackson's
        // default indenter, unchanged by this work), and this repo checks out with core.autocrlf=true, so
        // the committed golden arrives as CRLF on Windows and LF elsewhere. Both sides are compared with
        // CRLF folded to LF; every other byte (facts, verdicts, hashes, signature, JSON keys and values,
        // key order, null handling) is compared exactly. The canonical facts use a length-prefixed
        // encoding that contains no line breaks for these fixtures, so the fold cannot hide a fact change.
        if (expected != null) {
            expected = expected.replace("\r\n", "\n");
        }
        String actualForCompare = actual.replace("\r\n", "\n");
        if (expected == null || !expected.equals(actualForCompare)) {
            Path out = Path.of("target", "golden-actual", fixture + ".golden.txt");
            Files.createDirectories(out.getParent());
            Files.writeString(out, actual, StandardCharsets.UTF_8);
            if (expected == null) {
                fail("golden file " + resource + " is missing; actual output written to " + out.toAbsolutePath());
            }
            assertEquals(expected, actualForCompare, "control-free acta output drifted from the golden (actual written to "
                    + out.toAbsolutePath() + ")");
        }
    }
}
