package com.agentnotary.core.sign;

import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/**
 * A minimal PEM-like envelope for the notary's public key, shared by the app (which writes it) and the
 * offline CLI (which reads it), so both sides agree on the exact file format without either depending
 * on the other module.
 *
 * <p>Format (not X.509-standard PEM on purpose — it also carries the algorithm name, which a bare
 * X.509 PEM would not, and the CLI needs to know the parameter set to pick the right JCA provider call):
 * <pre>
 * -----BEGIN AGENT NOTARY PUBLIC KEY-----
 * Algorithm: ML-DSA-65
 * &lt;base64 of the X.509-encoded public key&gt;
 * -----END AGENT NOTARY PUBLIC KEY-----
 * </pre>
 */
public final class PublicKeyPemCodec {

    private static final String BEGIN = "-----BEGIN AGENT NOTARY PUBLIC KEY-----";
    private static final String END = "-----END AGENT NOTARY PUBLIC KEY-----";
    private static final String ALGORITHM_PREFIX = "Algorithm: ";

    private PublicKeyPemCodec() {
    }

    public static String encode(String algorithm, byte[] x509Encoded) {
        return BEGIN + System.lineSeparator()
                + ALGORITHM_PREFIX + algorithm + System.lineSeparator()
                + Base64.getEncoder().encodeToString(x509Encoded) + System.lineSeparator()
                + END + System.lineSeparator();
    }

    public record Decoded(String algorithm, byte[] x509Encoded) {
    }

    public static Decoded decode(String pemText) {
        List<String> lines = new ArrayList<>();
        for (String line : pemText.split("\\R")) {
            String trimmed = line.trim();
            if (!trimmed.isEmpty()) {
                lines.add(trimmed);
            }
        }
        if (lines.isEmpty() || !lines.get(0).equals(BEGIN) || !lines.get(lines.size() - 1).equals(END)) {
            throw new IllegalArgumentException("Not a valid agent-notary public key file (missing BEGIN/END markers)");
        }
        String algorithm = null;
        StringBuilder base64 = new StringBuilder();
        for (int i = 1; i < lines.size() - 1; i++) {
            String line = lines.get(i);
            if (line.startsWith(ALGORITHM_PREFIX)) {
                algorithm = line.substring(ALGORITHM_PREFIX.length()).trim();
            } else {
                base64.append(line);
            }
        }
        if (algorithm == null) {
            throw new IllegalArgumentException("Public key file is missing the 'Algorithm:' line");
        }
        return new Decoded(algorithm, Base64.getDecoder().decode(base64.toString()));
    }
}
