package com.agentnotary.core.acta;

import static com.agentnotary.core.TestFixtures.NOW;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.TestFixtures;
import com.agentnotary.core.ledger.LedgerEffect;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.sign.BcMlDsaSigner;
import com.agentnotary.core.verifier.InvariantVerifier;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import org.junit.jupiter.api.Test;

/**
 * PERMANENT REGRESSION TESTS for finding N3 of the 2026-09-17 21:45 fresh-context verification (attack
 * V6): <b>an unpaired UTF-16 surrogate collided with the literal {@code ?}</b> in the v3 canonical
 * encoding. Measured: {@code railReference} = a lone high surrogate, a lone low surrogate, and {@code ?}
 * - three different Java strings - produced ONE identical {@code coreHash}, one sealed hash and one
 * signature, because {@code String.getBytes(UTF_8)} substitutes {@code 0x3F} for an unpaired surrogate.
 * That refuted the encoding's own "uniquely decodable, whatever bytes the value contains" claim.
 *
 * <p>The fix REFUSES an ill-formed string by name instead of encoding it. The first test pins the
 * PREMISE (the substitution really happens - otherwise this class guards nothing); the rest fire both
 * ways: ill-formed refused, well-formed (including a real astral character) still encoded exactly as
 * before; and the offline verifier reports the refusal as a named failure rather than throwing.
 */
class ActaCanonicalUnpairedSurrogateTest {

    private static final String LONE_HIGH = "\uD800";
    private static final String LONE_LOW = "\uDC00";
    /** U+1F600, a well-formed surrogate PAIR: 2 UTF-16 units, 4 UTF-8 bytes. */
    private static final String EMOJI = "\uD83D\uDE00";

    @Test
    void premise_aLoneSurrogateEncodesAsQuestionMark() {
        assertArrayEquals("?".getBytes(StandardCharsets.UTF_8), LONE_HIGH.getBytes(StandardCharsets.UTF_8),
                "test premise: a lone high surrogate must really encode as '?', or this class guards nothing");
        assertArrayEquals("?".getBytes(StandardCharsets.UTF_8), LONE_LOW.getBytes(StandardCharsets.UTF_8));
    }

    // ---- FIRES ----

    @Test
    void aLoneHighSurrogate_isRefusedByName() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> ActaCanonical.encodeField(LONE_HIGH));
        assertTrue(e.getMessage().contains("CANONICAL_STRING_MALFORMED"), e.getMessage());
    }

    @Test
    void aLoneLowSurrogate_isRefusedByName() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> ActaCanonical.encodeField(LONE_LOW));
        assertTrue(e.getMessage().contains("CANONICAL_STRING_MALFORMED"), e.getMessage());
    }

    @Test
    void aHighSurrogateFollowedByAnOrdinaryChar_andAnOrdinaryCharFollowedByALowSurrogate_areRefused() {
        assertThrows(IllegalArgumentException.class, () -> ActaCanonical.encodeField(LONE_HIGH + "a"));
        assertThrows(IllegalArgumentException.class, () -> ActaCanonical.encodeField("a" + LONE_LOW));
        assertThrows(IllegalArgumentException.class, () -> ActaCanonical.encodeField("rail" + LONE_HIGH + "ref"));
    }

    /** The exact three values that shared one coreHash: through the REAL canonicalFacts entry point, two
     *  of them are now refused, so no two ACCEPTED inputs collide. */
    @Test
    void theThreeValuesThatCollided_noLongerShareAHash_becauseTwoAreRefused() {
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        String pinnedSalt = "d".repeat(64);

        String withQuestionMark = ActaCanonical.coreHash(factsWithRailReference(mandate, "?", pinnedSalt));
        assertEquals(64, withQuestionMark.length());
        assertThrows(IllegalArgumentException.class, () -> factsWithRailReference(mandate, LONE_HIGH, pinnedSalt));
        assertThrows(IllegalArgumentException.class, () -> factsWithRailReference(mandate, LONE_LOW, pinnedSalt));
    }

    /** The offline surface: an acta file carrying a lone surrogate (a JSON {@code \\uD800} escape, which
     *  Jackson decodes into exactly that char) FAILS CLOSED by name - {@code verify} returns, it does
     *  not throw, and nothing about the acta is reported as verified. */
    @Test
    void offlineVerifier_onAnActaCarryingALoneSurrogate_failsClosedByName() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        ActaRecord acta = buildPassingActa(keyPair);
        String json = ActaJson.toJson(acta);
        String tampered = json.replace("\"rail-ref-1\"", "\"\\uD800\"");
        assertFalse(json.equals(tampered), "test setup: the railReference must have been replaced in the JSON text");

        ActaRecord parsed = ActaJson.fromJson(tampered);
        assertEquals(LONE_HIGH, parsed.event().railReference(), "test setup: the parser must hand back the lone surrogate");

        ActaOfflineVerifier.Outcome outcome = ActaOfflineVerifier.verify(parsed, keyPair.getPublic().getEncoded());

        assertFalse(outcome.hashIntegrityOk());
        assertTrue(outcome.hashIntegrityDetail().contains("CANONICAL_STRING_MALFORMED"), outcome.hashIntegrityDetail());
        assertFalse(outcome.signatureOk(), "nothing is verified on a record that cannot be re-hashed honestly");
        assertFalse(outcome.overallPass());
        assertTrue(outcome.recomputedVerdicts().isEmpty());
    }

    // ---- DOES NOT FIRE ----

    @Test
    void wellFormedStrings_stillEncodeExactlyAsBefore() {
        assertEquals("1:?", ActaCanonical.encodeField("?"));
        assertEquals("0:", ActaCanonical.encodeField(""));
        assertEquals("~", ActaCanonical.encodeField(null));
        assertEquals("9:scammer-x", ActaCanonical.encodeField("scammer-x"));
        // A real astral character is a well-formed PAIR: 4 UTF-8 bytes, accepted, byte-length correct.
        assertEquals("4:" + EMOJI, ActaCanonical.encodeField(EMOJI));
        assertEquals("6:a" + EMOJI + "b", ActaCanonical.encodeField("a" + EMOJI + "b"));
        // Non-ASCII BMP text (2 and 3 UTF-8 bytes per char) is likewise untouched.
        assertEquals("4:\u00e9\u00e9", ActaCanonical.encodeField("\u00e9\u00e9"));
        assertEquals("3:\u20ac", ActaCanonical.encodeField("\u20ac"));
    }

    @Test
    void anActaWhoseRailReferenceIsAnEmoji_buildsAndVerifiesClean() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        BcMlDsaSigner signer = new BcMlDsaSigner(keyPair);
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        ActionEventCore event = new ActionEventCore("pay", "vendor-a", 4_000L, "USD", "rail-" + EMOJI,
                "intent-hash-abc", NOW);
        ActaRecord acta = ActaBuilder.build("acta-emoji", NOW, null, mandate, event, null, null, 4_000L,
                TestFixtures.ledgerEffect(100_000L, 4_000L), InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS,
                ActaCanonical.GENESIS_HASH, 1L, signer);

        ActaOfflineVerifier.Outcome outcome = ActaOfflineVerifier.verify(
                ActaJson.fromJson(ActaJson.toJson(acta)), keyPair.getPublic().getEncoded());
        assertTrue(outcome.overallPass(), outcome.toString());
    }

    // ---- helpers ----

    private static ActaRecord buildPassingActa(KeyPair keyPair) {
        BcMlDsaSigner signer = new BcMlDsaSigner(keyPair);
        MandateSnapshot mandate = TestFixtures.mandate(10_000L, 25_000L);
        ActionEventCore event = TestFixtures.event("vendor-a", 4_000L, "USD", NOW);
        LedgerEffect ledgerEffect = TestFixtures.ledgerEffect(100_000L, 4_000L);
        return ActaBuilder.build("acta-1", NOW, null, mandate, event, null, null, 4_000L, ledgerEffect,
                InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS, ActaCanonical.GENESIS_HASH, 1L, signer);
    }

    private static String factsWithRailReference(MandateSnapshot mandate, String railReference, String salt) {
        ActionEventCore event = new ActionEventCore("pay", "vendor-a", 4_000L, "USD", railReference,
                "intent-hash-abc", NOW);
        return ActaCanonical.canonicalFacts("acta-1", NOW, null, mandate, event, null, null, 4_000L,
                TestFixtures.ledgerEffect(100_000L, 4_000L), InvariantVerifier.DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS,
                new ActaCanonical.SignedAttributes(ActaCanonical.ACTA_FORMAT_VERSION, "DECLARED", 1L,
                        "ML-DSA-65", true, true, salt, ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, null, null));
    }
}
