package com.agentnotary.app.keys;

import com.agentnotary.core.sign.BcMlDsaSigner;
import com.agentnotary.core.sign.PublicKeyPemCodec;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;

/**
 * One-time migration: {@code java -jar notary-app.jar encrypt-key-file} encrypts an existing PLAINTEXT
 * {@code notary-private.key} IN PLACE with a passphrase ({@link PassphraseKeyFileCodec}).
 *
 * <ul>
 *   <li>The passphrase comes only from {@value KeyPassphraseSource#ENV_VAR} or the echo-off prompt
 *       (asked twice). The command takes NO arguments: any extra argument is refused and never echoed,
 *       because an argument is exactly where a passphrase must not be.</li>
 *   <li>It writes NO plaintext backup, and has no option to. The encrypted text is written to a temp
 *       file in the same directory, decrypted back and compared, then moved over the original in one
 *       atomic rename; the result is re-read from disk and compared again.</li>
 *   <li>{@code notary-public.pem} is never touched, so the key fingerprint cannot change; it is printed
 *       (SHA-256 of the public key's X.509 bytes, the same number the ceremony reads aloud).</li>
 *   <li>It refuses: an already-encrypted file, a half pair, a pair whose halves do not match, no
 *       passphrase, a passphrase shorter than {@value PassphraseKeyFileCodec#MIN_NEW_PASSPHRASE_LENGTH}.
 *       Every refusal leaves the directory exactly as it was.</li>
 * </ul>
 *
 * <p>What it cannot do: erase the old plaintext bytes from the disk's free space or from any copy made
 * earlier. The operator is told so.
 */
public final class EncryptKeyFileCommand {

    public static final String NAME = "encrypt-key-file";

    private EncryptKeyFileCommand() {
    }

    /** Production entry point, called from {@code NotaryApplication.main} before Spring starts. */
    public static int run(String[] args, PrintStream out, PrintStream err) {
        String env = System.getenv(NotaryKeyManager.ENV_VAR);
        String keyDir = env != null ? env : System.getProperty(NotaryKeyManager.ENV_VAR);
        return run(args, keyDir, KeyPassphraseSource.fromEnvironmentOrTerminal(), out, err);
    }

    static int run(String[] args, String keyDirPath, KeyPassphraseSource passphraseSource, PrintStream out,
                   PrintStream err) {
        if (args.length != 1 || !NAME.equals(args[0])) {
            err.println("Refusing: `" + NAME + "` takes no arguments (" + Math.max(0, args.length - 1)
                    + " extra given; not echoed). The passphrase comes only from the environment variable "
                    + KeyPassphraseSource.ENV_VAR + " or the prompt, and this command never writes a plaintext "
                    + "backup. Nothing was changed.");
            return 2;
        }
        if (keyDirPath == null || keyDirPath.isBlank()) {
            err.println("Refusing: " + NotaryKeyManager.ENV_VAR + " is not set, so there is no key directory to "
                    + "encrypt. Nothing was changed.");
            return 2;
        }
        Path dir = Path.of(keyDirPath);
        Path privateKeyPath = dir.resolve(NotaryKeyManager.PRIVATE_KEY_FILE);
        Path publicKeyPath = dir.resolve(NotaryKeyManager.PUBLIC_KEY_FILE);
        if (!Files.isRegularFile(privateKeyPath) || !Files.isRegularFile(publicKeyPath)) {
            err.println("Refusing: " + dir + " does not hold both " + NotaryKeyManager.PRIVATE_KEY_FILE + " and "
                    + NotaryKeyManager.PUBLIC_KEY_FILE + ". Nothing to encrypt, and a half pair is a custody "
                    + "accident to resolve first. Nothing was changed.");
            return 1;
        }
        byte[] plaintextPkcs8 = null;
        char[] passphrase = null;
        try {
            String privateText = Files.readString(privateKeyPath, StandardCharsets.UTF_8);
            if (PassphraseKeyFileCodec.isEncrypted(privateText)) {
                err.println("Refusing: " + privateKeyPath + " is already encrypted. Nothing was changed.");
                return 1;
            }
            PublicKeyPemCodec.Decoded decoded =
                    PublicKeyPemCodec.decode(Files.readString(publicKeyPath, StandardCharsets.UTF_8));
            if (!BcMlDsaSigner.ALGORITHM.equals(decoded.algorithm())) {
                err.println("Refusing: " + publicKeyPath + " declares algorithm " + decoded.algorithm()
                        + ", expected " + BcMlDsaSigner.ALGORITHM + ". Nothing was changed.");
                return 1;
            }
            PublicKey publicKey = BcMlDsaSigner.decodePublicKey(decoded.x509Encoded());
            plaintextPkcs8 = Base64.getDecoder().decode(privateText.trim());
            NotaryKeyManager.requireHalvesMatch(
                    new KeyPair(publicKey, BcMlDsaSigner.decodePrivateKey(plaintextPkcs8)), privateKeyPath);

            passphrase = passphraseSource.passphrase(true);
            if (passphrase == null) {
                err.println("Refusing: no passphrase. Set the environment variable " + KeyPassphraseSource.ENV_VAR
                        + " (never a -D or a command-line argument) or run from a terminal so it can prompt. "
                        + "Nothing was changed.");
                return 1;
            }
            if (passphrase.length < PassphraseKeyFileCodec.MIN_NEW_PASSPHRASE_LENGTH) {
                err.println("Refusing: the passphrase must be at least "
                        + PassphraseKeyFileCodec.MIN_NEW_PASSPHRASE_LENGTH + " characters. Nothing was changed.");
                return 1;
            }
            String encrypted = PassphraseKeyFileCodec.encrypt(plaintextPkcs8, passphrase);
            if (!decryptsTo(encrypted, passphrase, plaintextPkcs8)) {
                err.println("Refusing: the encrypted text did not decrypt back to the same key. Nothing was changed.");
                return 1;
            }
            Path temp = Files.createTempFile(dir, NotaryKeyManager.PRIVATE_KEY_FILE + ".", ".encrypting");
            try {
                Files.writeString(temp, encrypted, StandardCharsets.UTF_8);
                Files.move(temp, privateKeyPath, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (IOException e) {
                Files.deleteIfExists(temp);
                err.println("Refusing: could not replace " + privateKeyPath + " atomically (" + e.getClass().getSimpleName()
                        + "). The plaintext file is unchanged and no encrypted copy was left behind.");
                return 1;
            }
            if (!decryptsTo(Files.readString(privateKeyPath, StandardCharsets.UTF_8), passphrase, plaintextPkcs8)) {
                err.println("ALARM: " + privateKeyPath + " was replaced but does not decrypt back to the same key. "
                        + "Do not delete anything; stop and investigate.");
                return 3;
            }
            out.println("Encrypted in place: " + privateKeyPath + " (" + PassphraseKeyFileCodec.DESCRIPTION + ").");
            out.println("Key fingerprint, unchanged (SHA-256 of the public key X.509 bytes): "
                    + sha256Hex(decoded.x509Encoded()));
            out.println("No plaintext backup was written. NEXT: copy the ENCRYPTED " + NotaryKeyManager.PRIVATE_KEY_FILE
                    + " together with " + NotaryKeyManager.PUBLIC_KEY_FILE + " to a backup OUTSIDE your home "
                    + "directory. Destroy every older PLAINTEXT copy (backups, sync folders): this command cannot "
                    + "reach them, nor the old bytes left in the disk's free space.");
            out.println("From now on the service starts only with the passphrase in " + KeyPassphraseSource.ENV_VAR
                    + " or typed at the prompt; it no longer starts unattended.");
            return 0;
        } catch (IOException e) {
            err.println("Refusing: could not read or write the key directory " + dir + " ("
                    + e.getClass().getSimpleName() + "). Check the files; the plaintext file was not replaced.");
            return 1;
        } catch (IllegalStateException | IllegalArgumentException e) {
            err.println("Refusing: " + e.getMessage() + " Nothing was changed.");
            return 1;
        } finally {
            if (passphrase != null) {
                Arrays.fill(passphrase, '\0');
            }
            if (plaintextPkcs8 != null) {
                Arrays.fill(plaintextPkcs8, (byte) 0);
            }
        }
    }

    private static boolean decryptsTo(String encryptedText, char[] passphrase, byte[] expected) {
        byte[] back = null;
        try {
            back = PassphraseKeyFileCodec.decrypt(encryptedText, passphrase);
            return Arrays.equals(back, expected);
        } catch (PassphraseKeyFileCodec.WrongPassphraseException | IllegalStateException e) {
            return false;
        } finally {
            if (back != null) {
                Arrays.fill(back, (byte) 0);
            }
        }
    }

    static String sha256Hex(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is unavailable in this JVM", e);
        }
    }
}
