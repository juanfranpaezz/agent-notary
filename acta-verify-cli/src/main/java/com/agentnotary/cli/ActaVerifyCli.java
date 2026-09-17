package com.agentnotary.cli;

import com.agentnotary.core.acta.ActaJson;
import com.agentnotary.core.acta.ActaOfflineVerifier;
import com.agentnotary.core.acta.ActaRecord;
import com.agentnotary.core.sign.PublicKeyPemCodec;
import com.agentnotary.core.verifier.Verdict;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Offline acta verifier: {@code java -jar acta-verify.jar <acta.json> <notary-public-key.pem>
 * [<previous-acta.json>]}.
 *
 * <p>No network access, no dependency on a running notary. Re-checks the hash, the chain link and the
 * signature, and re-runs the six invariants purely from the acta's own embedded data
 * (see {@link ActaOfflineVerifier} for how). Exit code 0 means every check passed; exit code 1 means at
 * least one failed (the specific failing rule is printed either way — this tool never just prints a
 * bare PASS/FAIL with no reason). Exit code 2 means the tool itself could not run (bad args, unreadable
 * files) — distinct from a verification FAIL.
 *
 * <p>The optional third argument (added 2026-09-15, adversarial review defect CC-6) is the PRECEDING
 * acta in the chain. Without it, chain-continuity can only be checked as self-consistency (does this
 * record's own hash recompute from its own content) — a forged {@code previousHash}, re-sealed
 * consistently around the forgery, would NOT be caught. With it, {@code CHAIN_CONTINUITY} verifies the
 * declared {@code previousHash} against the supplied acta's ACTUAL hash, so a forged link fails.
 */
public final class ActaVerifyCli {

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

        out.println("Acta " + acta.actaId() + " (chain seq " + acta.chainSeq()
                + ", evidence grade " + acta.evidenceGrade() + ")");
        out.println();
        out.println(padLabel("HASH_INTEGRITY") + verdictLabel(outcome.hashIntegrityOk()) + "  " + outcome.hashIntegrityDetail());
        out.println(padLabel("SIGNATURE") + verdictLabel(outcome.signatureOk()) + "  " + outcome.signatureDetail());
        for (Verdict v : outcome.recomputedVerdicts()) {
            out.println(padLabel(v.rule()) + verdictLabel(v.pass()) + "  " + v.detail());
        }
        out.println();
        out.println("OVERALL: " + verdictLabel(outcome.overallPass()));

        return outcome.overallPass() ? 0 : 1;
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
