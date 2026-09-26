package com.agentnotary.app.keys;

import java.io.Console;
import java.util.Arrays;

/**
 * Where the notary key passphrase comes from. The production source reads ONLY the environment
 * variable {@value #ENV_VAR}, or an echo-off prompt on a real terminal when that variable is absent.
 * It NEVER reads a command-line argument or a JVM system property: both are part of the process
 * command line, which process listings show to other local users. A {@code -D}{@value #ENV_VAR} is
 * therefore a refusal, not a fallback.
 *
 * <p>Returns {@code null} when no passphrase is available. The caller owns the returned array and
 * zeroes it after use. Nothing here logs or prints the value.
 */
@FunctionalInterface
public interface KeyPassphraseSource {

    String ENV_VAR = "AGENT_NOTARY_KEY_PASSPHRASE";

    /**
     * @param confirmAtPrompt when the value comes from the interactive prompt, ask twice and refuse on
     *                        a mismatch (used when a NEW encrypted file is about to be written).
     */
    char[] passphrase(boolean confirmAtPrompt);

    /** The production source: environment variable, else an echo-off prompt on a real terminal, else none. */
    static KeyPassphraseSource fromEnvironmentOrTerminal() {
        return confirm -> {
            if (System.getProperty(ENV_VAR) != null) {
                throw new IllegalStateException("Refusing to start: the notary key passphrase was given as the "
                        + "JVM system property -D" + ENV_VAR + ". A -D value is part of the process command line, "
                        + "which process listings show to other local users. Remove it, and put the passphrase "
                        + "in the environment variable " + ENV_VAR + " or type it at the prompt.");
            }
            String env = System.getenv(ENV_VAR);
            if (env != null && !env.isEmpty()) {
                return env.toCharArray();
            }
            Console console = System.console();
            if (console == null || !isTerminal(console)) {
                return null;
            }
            char[] first = console.readPassword("Notary key passphrase (input hidden): ");
            if (first == null || first.length == 0) {
                return null;
            }
            if (confirm) {
                char[] second = console.readPassword("Repeat the notary key passphrase: ");
                boolean same = second != null && Arrays.equals(first, second);
                if (second != null) {
                    Arrays.fill(second, '\0');
                }
                if (!same) {
                    Arrays.fill(first, '\0');
                    throw new IllegalStateException("Refusing: the two passphrases typed at the prompt differ.");
                }
            }
            return first;
        };
    }

    /**
     * JDK 22+ returns a Console even when stdin/stdout are not a terminal and adds {@code isTerminal()};
     * JDK 21 returns null in that case. Probed reflectively so the same jar is honest on both.
     */
    private static boolean isTerminal(Console console) {
        try {
            return (Boolean) Console.class.getMethod("isTerminal").invoke(console);
        } catch (NoSuchMethodException e) {
            return true;
        } catch (ReflectiveOperationException e) {
            return false;
        }
    }
}
