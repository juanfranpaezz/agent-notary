package com.agentnotary.cli;

import com.agentnotary.core.acta.ActaCanonical;
import com.agentnotary.core.acta.ActaJson;
import com.agentnotary.core.acta.ActaOfflineVerifier;
import com.agentnotary.core.acta.ActaRecord;
import com.agentnotary.core.sign.PublicKeyPemCodec;
import com.agentnotary.core.verifier.Verdict;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;

/**
 * Offline acta verifier: {@code java -jar acta-verify.jar <acta.json> <notary-public-key.pem>
 * [<previous-acta.json>]}.
 *
 * <p>No network access, no dependency on a running notary. Re-checks the hash, the chain link and the
 * signature, and re-runs the six invariants purely from the acta's own embedded data
 * (see {@link ActaOfflineVerifier} for how). Exit code 0 means every check passed; exit code 1 means at
 * least one failed (the specific failing rule is printed either way - this tool never just prints a
 * bare PASS/FAIL with no reason). Exit code 2 means the tool itself could not run (bad args, unreadable
 * files) - distinct from a verification FAIL.
 *
 * <p>The optional third argument (added 2026-09-15, adversarial review defect CC-6) is the PRECEDING
 * acta in the chain. Without it, chain-continuity can only be checked as self-consistency (does this
 * record's own hash recompute from its own content) - a forged {@code previousHash}, re-sealed
 * consistently around the forgery, would NOT be caught. With it, {@code CHAIN_CONTINUITY} verifies the
 * declared {@code previousHash} against the supplied acta's ACTUAL hash, so a forged link fails.
 *
 * <p><b>TRUST ANCHOR, added 2026-09-17 (independent verification, defect CC-3).</b> A self-consistent
 * chain signed by an ATTACKER-generated key and verified with that same attacker key printed a bare
 * {@code OVERALL: PASS} with no warning: mathematically correct, commercially misleading, because a
 * signature proves integrity against whatever key you hand it, never the IDENTITY of the signer. The
 * tool now always prints a {@code TRUST_ANCHOR} line with the SHA-256 fingerprint of the key it was
 * given, and:
 * <ul>
 *   <li>no pin configured -> {@code WARNING}, and the OVERALL line is QUALIFIED, never bare. Exit code
 *       is unchanged (0), because an unpinned key is a deployment gap, not a broken acta.</li>
 *   <li>a pin configured and matching -> {@code PASS}, clean OVERALL line.</li>
 *   <li>a pin configured and NOT matching -> {@code FAIL}, {@code OVERALL: FAIL}, exit code 1.</li>
 * </ul>
 * The pin is the expected SHA-256 hex of the X.509-encoded public key, read from the environment
 * variable {@code AGENT_NOTARY_TRUSTED_KEY_SHA256} or the JVM system property of the same name (the
 * same env-or-property idiom {@code NotaryKeyManager} already uses, so a test or a {@code java -D...}
 * invocation can set it without OS-level env mutation).
 */
public final class ActaVerifyCli {

    public static final String TRUSTED_KEY_VAR = "AGENT_NOTARY_TRUSTED_KEY_SHA256";

    private ActaVerifyCli() {
    }

    public static void main(String[] args) {
        int exitCode = run(args, System.out, System.err);
        System.exit(exitCode);
    }

    /** The testable core: no {@code System.exit}, so a unit test can call this directly and assert the
     *  returned code and the printed lines. */
    public static int run(String[] args, PrintStream out, PrintStream err) {
        if (args.length != 2 && args.length != 3) {
            err.println("Usage: java -jar acta-verify.jar <acta.json> <notary-public-key.pem> [<previous-acta.json>]");
            return 2;
        }
        Path actaPath = Path.of(args[0]);
        Path publicKeyPath = Path.of(args[1]);

        ActaRecord acta;
        try {
            acta = ActaJson.fromJson(Files.readString(actaPath));
        } catch (IOException | IllegalArgumentException e) {
            err.println("Could not read/parse acta file " + actaPath + ": " + e.getMessage());
            return 2;
        }

        byte[] publicKeyX509;
        try {
            String pemText = Files.readString(publicKeyPath);
            PublicKeyPemCodec.Decoded decoded = PublicKeyPemCodec.decode(pemText);
            publicKeyX509 = decoded.x509Encoded();
        } catch (IOException | IllegalArgumentException e) {
            err.println("Could not read/parse public key file " + publicKeyPath + ": " + e.getMessage());
            return 2;
        }

        ActaRecord previousActaOrNull = null;
        if (args.length == 3) {
            Path previousActaPath = Path.of(args[2]);
            try {
                previousActaOrNull = ActaJson.fromJson(Files.readString(previousActaPath));
            } catch (IOException | IllegalArgumentException e) {
                err.println("Could not read/parse previous acta file " + previousActaPath + ": " + e.getMessage());
                return 2;
            }
        }

        ActaOfflineVerifier.Outcome outcome = ActaOfflineVerifier.verify(acta, publicKeyX509, previousActaOrNull);
        TrustAnchor anchor = evaluateTrustAnchor(publicKeyX509);

        // ORDER CHANGED 2026-09-17 20:25 (open item O13). The header used to print
        // "evidence grade ATTESTED" as the FIRST line, four lines above the HASH_INTEGRITY result. On a
        // file whose grade had been tampered with, the first thing a reader saw was the attacker's claim,
        // stated by this tool in its own voice, and the refutation arrived later. The integrity verdicts
        // now come FIRST, and the header fields that come from the file are printed afterwards, each
        // explicitly labelled as claimed-by-the-file and qualified by whether integrity actually held.
        out.println(padLabel("TRUST_ANCHOR") + anchor.label() + "  " + anchor.detail());
        out.println(padLabel("HASH_INTEGRITY") + verdictLabel(outcome.hashIntegrityOk()) + "  " + outcome.hashIntegrityDetail());
        out.println(padLabel("SIGNATURE") + verdictLabel(outcome.signatureOk()) + "  " + outcome.signatureDetail());
        // EVIDENCE_GRADE (2026-09-22): the grade is no longer taken on the notary's word. It is
        // re-derived from the acta's own rail evidence by ActaOfflineVerifier, independently of the
        // builder that sealed it, and a disagreement is a FIRST-CLASS failure - its own named line here,
        // EVIDENCE_GRADE_MISMATCH in the detail, OVERALL: FAIL, exit code 1 - never a warning.
        // A4 (2026-09-22): "could not be re-derived" is NOT "was refuted", and printing FAIL for both
        // accuses an honest, lawfully-erased record of carrying a wrong grade. Three distinct states
        // now: PASS (re-derived, agrees), FAIL (re-derived, DISAGREES - the real mismatch), and
        // N/A (no re-derivation was possible at all: body erased, or an unsupported acta format).
        // N/A is not a pass - OVERALL still fails - but it never states an accusation.
        boolean gradeWasRederived = outcome.rederivedEvidenceGradeOrNull() != null;
        out.println(padLabel("EVIDENCE_GRADE")
                + (gradeWasRederived ? verdictLabel(outcome.evidenceGradeOk()) : "N/A ") + "  "
                + outcome.evidenceGradeDetail());
        for (Verdict v : outcome.recomputedVerdicts()) {
            out.println(padLabel(v.rule()) + verdictLabel(v.pass()) + "  " + v.detail());
        }
        out.println();

        boolean integrityHeld = outcome.hashIntegrityOk() && outcome.signatureOk() && !anchor.pinMismatch()
                && outcome.evidenceGradeOk();
        String headerQualifier = integrityHeld
                ? "verified: these values are covered by the signature checked above"
                : "CLAIMED BY THE FILE, NOT VERIFIED -- a check above did not hold, so nothing in this "
                        + "line is evidence of anything";
        out.println("Acta header (" + headerQualifier + ")");
        out.println("  actaId         " + acta.actaId());
        out.println("  chain seq      " + acta.chainSeq());
        String gradeQualifier;
        if (outcome.evidenceGradeOk()) {
            gradeQualifier = "";
        } else if (gradeWasRederived) {
            gradeQualifier = " -- REFUTED: this acta's own evidence re-derives to "
                    + outcome.rederivedEvidenceGradeOrNull() + ", see the EVIDENCE_GRADE line above";
        } else {
            gradeQualifier = " -- NOT RE-DERIVABLE, which is NOT a refutation: this tool could not "
                    + "re-derive the grade from this record at all, so the label above is neither "
                    + "confirmed nor contradicted, see the EVIDENCE_GRADE line";
        }
        out.println("  evidence grade " + acta.evidenceGrade() + gradeQualifier
                + " (source: " + describeEvidenceSource(acta) + ")");
        out.println("  format         " + describeFormat(acta));
        out.println();

        boolean overallPass = outcome.overallPass() && !anchor.pinMismatch();
        if (!overallPass) {
            out.println("OVERALL: FAIL");
        } else if (anchor.pinned()) {
            out.println("OVERALL: PASS");
        } else {
            // Never a BARE "OVERALL: PASS" when the signing key is not pinned (defect CC-3).
            out.println("OVERALL: PASS -- BUT THE SIGNING KEY IS NOT PINNED: this proves the acta is "
                    + "intact and signed by the holder of the supplied key, NOT that the key belongs to "
                    + "the notary you think it does. Pin it with " + TRUSTED_KEY_VAR + "=" + anchor.fingerprint());
        }
        return overallPass ? 0 : 1;
    }

    private record TrustAnchor(boolean pinned, boolean pinMismatch, String fingerprint, String label, String detail) {
    }

    private static TrustAnchor evaluateTrustAnchor(byte[] publicKeyX509) {
        String fingerprint = sha256HexOfKey(publicKeyX509);
        String expected = System.getenv(TRUSTED_KEY_VAR);
        if (expected == null) {
            expected = System.getProperty(TRUSTED_KEY_VAR);
        }
        if (expected == null || expected.isBlank()) {
            return new TrustAnchor(false, false, fingerprint, "WARNING",
                    "the supplied key is NOT pinned. A self-signed chain produced by anyone verifies "
                            + "against their own key. Supplied key SHA-256: " + fingerprint
                            + " (set " + TRUSTED_KEY_VAR + " to the fingerprint you trust)");
        }
        String normalizedExpected = expected.trim().toLowerCase(Locale.ROOT);
        if (!normalizedExpected.equals(fingerprint)) {
            return new TrustAnchor(true, true, fingerprint, "FAIL",
                    "TRUST_ANCHOR_MISMATCH: pinned fingerprint " + normalizedExpected
                            + " but the supplied key is " + fingerprint);
        }
        return new TrustAnchor(true, false, fingerprint, "PASS",
                "supplied key matches the pinned fingerprint " + fingerprint);
    }

    private static String sha256HexOfKey(byte[] publicKeyX509) {
        try {
            byte[] digest = java.security.MessageDigest.getInstance("SHA-256").digest(publicKeyX509);
            StringBuilder sb = new StringBuilder(64);
            for (byte b : digest) {
                sb.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
            }
            return sb.toString();
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }

    private static String describeFormat(ActaRecord acta) {
        String declared = acta.actaFormatVersion();
        if (declared == null || declared.isBlank()) {
            return "UNVERSIONED/pre-" + ActaCanonical.ACTA_FORMAT_VERSION;
        }
        return declared;
    }

    /** Spells out what an evidence grade is actually resting on (EVIDENCE-GRADE-POLICY ACTION A4), so
     *  "ATTESTED" can never be read as "the rail told us" when the rail confirmation arrived in the same
     *  payload as the intent it is supposed to corroborate. */
    private static String describeEvidenceSource(ActaRecord acta) {
        String source = acta.evidenceSource();
        if (source == null || source.isBlank()) {
            return "UNDECLARED";
        }
        if (ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED.equals(source)) {
            return source + " -- the rail confirmation was supplied by the CLIENT, in the same payload as "
                    + "the intent it corroborates; the notary did not fetch it from the rail";
        }
        return source;
    }

    private static String padLabel(String label) {
        StringBuilder sb = new StringBuilder(label);
        while (sb.length() < 20) {
            sb.append(' ');
        }
        return sb.toString();
    }

    private static String verdictLabel(boolean pass) {
        return pass ? "PASS" : "FAIL";
    }
}
