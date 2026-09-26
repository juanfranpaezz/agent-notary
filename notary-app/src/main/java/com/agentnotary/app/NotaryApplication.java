package com.agentnotary.app;

import com.agentnotary.app.keys.EncryptKeyFileCommand;
import com.agentnotary.app.keys.KeyPassphraseSource;
import java.util.Locale;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Agent Notary — Phase 0 beta 1. A deterministic, no-model witness for AI-agent money movements
 * (ACTA-SPEC-v0.md). Witness mode only: mandate registration, action ingest, double-entry ledger,
 * six invariants, hash chain, ML-DSA signing, acta retrieval.
 */
@SpringBootApplication
public class NotaryApplication {

    public static void main(String[] args) {
        refusePassphraseArguments(args);
        refusePassphraseSystemProperty();
        if (args.length > 0 && EncryptKeyFileCommand.NAME.equals(args[0])) {
            System.exit(EncryptKeyFileCommand.run(args, System.out, System.err));
        }
        SpringApplication.run(NotaryApplication.class, args);
    }

    /**
     * The key passphrase is read only from the environment or a terminal prompt ({@link KeyPassphraseSource}).
     * An argument that NAMES a passphrase is a refusal, so a {@code --...passphrase=...} typed out of habit
     * fails loudly instead of being silently ignored while the value sits in the process list. The value is
     * never echoed. Limit: a bare value with no "passphrase" in it cannot be recognised.
     */
    static void refusePassphraseArguments(String[] args) {
        for (String arg : args) {
            if (arg != null && arg.toLowerCase(Locale.ROOT).contains("passphrase")) {
                throw new IllegalStateException("Refusing to start: a command-line argument mentions a passphrase "
                        + "(value not echoed). Command-line arguments are visible in process listings; give the "
                        + "notary key passphrase only in the environment variable " + KeyPassphraseSource.ENV_VAR
                        + " or at the terminal prompt.");
            }
        }
    }

    /**
     * A {@code -D}{@value KeyPassphraseSource#ENV_VAR} is refused HERE, before anything else, whether or not a
     * passphrase will be needed. The check inside {@link KeyPassphraseSource} runs only when the passphrase is
     * consulted, so on the plaintext opt-in path the notary used to start with the value sitting in its
     * command line (gate fix F1, 2026-09-26). The value is never echoed.
     */
    static void refusePassphraseSystemProperty() {
        if (System.getProperty(KeyPassphraseSource.ENV_VAR) != null) {
            throw new IllegalStateException("Refusing to start: the notary key passphrase was given as the JVM "
                    + "system property -D" + KeyPassphraseSource.ENV_VAR + " (value not echoed). A -D value is part "
                    + "of the process command line, which process listings show to other local users. Remove it, "
                    + "and put the passphrase in the environment variable " + KeyPassphraseSource.ENV_VAR
                    + " or type it at the prompt.");
        }
    }
}
