package com.agentnotary.app.keys;

import com.agentnotary.core.sign.BcMlDsaSigner;
import com.agentnotary.core.sign.NotarySigner;
import com.agentnotary.core.sign.PublicKeyPemCodec;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Arrays;
import java.util.Base64;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Loads or generates the notary's ML-DSA-65 key pair from a directory named by an environment
 * variable, OUTSIDE the repo, and FAILS CLOSED if that variable is missing or blank — the app refuses
 * to start rather than fall back to an ephemeral or a hardcoded key.
 *
 * <p>NEVER logs, prints, or exposes private key MATERIAL: the only things this class ever returns or
 * logs are the directory path, the public key, and a fixed success/failure message.
 *
 * <p><b>HARDENED 2026-09-20, from the key-ceremony run-sheet's open gaps.</b>
 * <ul>
 *   <li><b>OG-3 - a half pair used to mint a NEW identity in silence.</b> The pair was loaded only
 *       when BOTH files existed and a new one was generated otherwise, overwriting whatever half was
 *       present. So a private key lost to a partial restore, an interrupted copy or a half-finished
 *       backup gave the notary a brand-new identity with no error at all - and every acta signed
 *       before that moment would stop verifying against the fingerprint read aloud in the ceremony,
 *       while the log line looked like an ordinary first start. A directory holding EXACTLY ONE half
 *       is now a refusal to start. Minting stays automatic when NEITHER file is there, which is the
 *       ceremony's own first run and every throwaway demo directory.</li>
 *   <li><b>OG-1 (partial) - the private key file gets the tightest permissions this filesystem
 *       offers</b>, and the outcome is REPORTED rather than assumed: see
 *       {@link #privateKeyPermissionsNote()}. Permissions are not encryption; see the next item.</li>
 *   <li><b>2026-09-26 - the private key file is ENCRYPTED with a passphrase</b> (founder decision
 *       25-09-2026: a password on the key file, a backup outside his home, and the service no longer
 *       starts unattended). The file is a PKCS#8 EncryptedPrivateKeyInfo, see
 *       {@link PassphraseKeyFileCodec}; the passphrase comes ONLY from the environment variable
 *       {@value KeyPassphraseSource#ENV_VAR} or an echo-off terminal prompt, see
 *       {@link KeyPassphraseSource}. An encrypted file with no or a wrong passphrase is a refusal to
 *       start. A NEW key is minted encrypted when a passphrase is available. An UNENCRYPTED file (the
 *       legacy format, or a new one minted with no passphrase) is used only behind the explicit opt-in
 *       {@value #ALLOW_PLAINTEXT_ENV_VAR}=true, with a WARN; without it, a refusal naming the one-time
 *       migration command {@link EncryptKeyFileCommand}.</li>
 * </ul>
 */
@Component
public final class NotaryKeyManager {

    public static final String ENV_VAR = "AGENT_NOTARY_KEY_DIR";
    /** Explicit opt-in to run on an UNENCRYPTED private key file (tests, the throwaway demo). Exactly "true". */
    public static final String ALLOW_PLAINTEXT_ENV_VAR = "AGENT_NOTARY_ALLOW_PLAINTEXT_KEY";
    static final String PRIVATE_KEY_FILE = "notary-private.key";
    static final String PUBLIC_KEY_FILE = "notary-public.pem";

    private static final Logger log = LoggerFactory.getLogger(NotaryKeyManager.class);

    private final NotarySigner signer;
    private final Path keyDir;
    private final String privateKeyPermissionsNote;
    private final boolean privateKeyEncrypted;

    public NotaryKeyManager() {
        this(requireEnv(), KeyPassphraseSource.fromEnvironmentOrTerminal(), plaintextKeyAllowed());
    }

    /** Package-visible constructor used directly by tests, bypassing {@link System#getenv()} for the directory. */
    NotaryKeyManager(String keyDirPath) {
        this(keyDirPath, KeyPassphraseSource.fromEnvironmentOrTerminal(), plaintextKeyAllowed());
    }

    /** Package-visible constructor with every input explicit, so tests control passphrase and opt-in. */
    NotaryKeyManager(String keyDirPath, KeyPassphraseSource passphraseSource, boolean allowPlaintextKey) {
        if (keyDirPath == null || keyDirPath.isBlank()) {
            throw new IllegalStateException(
                    "Refusing to start: " + ENV_VAR + " is not set. The notary key must live in a file "
                            + "outside the repo; there is no insecure fallback. Set " + ENV_VAR
                            + " to a local directory and restart.");
        }
        this.keyDir = Path.of(keyDirPath);
        try {
            Files.createDirectories(keyDir);
        } catch (IOException e) {
            throw new UncheckedIOException("Could not create the notary key directory " + keyDir, e);
        }
        Path privateKeyPath = keyDir.resolve(PRIVATE_KEY_FILE);
        Path publicKeyPath = keyDir.resolve(PUBLIC_KEY_FILE);
        boolean hasPrivate = Files.exists(privateKeyPath);
        boolean hasPublic = Files.exists(publicKeyPath);
        if (hasPrivate != hasPublic) {
            // OG-3. Exactly one half of the pair is present, which is never a normal state: it is a
            // partial restore, an interrupted copy, or a deletion. Minting here would silently give
            // the notary a NEW identity and every acta signed under the old key would stop verifying
            // against the published fingerprint, with nothing to show for it but a log line that
            // reads like a first start. No key material is named in this message - only file names.
            throw new IllegalStateException(
                    "Refusing to start: the notary key directory " + keyDir + " holds "
                            + (hasPrivate ? PRIVATE_KEY_FILE + " but NOT " + PUBLIC_KEY_FILE
                                          : PUBLIC_KEY_FILE + " but NOT " + PRIVATE_KEY_FILE)
                            + ". Exactly one half of the key pair is present, so this is an unresolved "
                            + "custody accident, not a first start. Generating a new pair here would give "
                            + "the notary a NEW IDENTITY and every acta already signed under the old key "
                            + "would stop verifying against the published fingerprint. Restore the missing "
                            + "file from the ceremony backup, or point " + ENV_VAR + " at an EMPTY "
                            + "directory if a deliberately new identity is what you want.");
        }
        KeyPair keyPair;
        if (hasPrivate) {
            keyPair = loadExisting(privateKeyPath, publicKeyPath, passphraseSource, allowPlaintextKey);
            log.info("Loaded existing notary ML-DSA-65 key pair from {}", keyDir);
        } else {
            keyPair = BcMlDsaSigner.generateKeyPair();
            persist(keyPair, privateKeyPath, publicKeyPath, passphraseSource, allowPlaintextKey);
            log.info("Generated a new notary ML-DSA-65 key pair at {}", keyDir);
        }
        this.privateKeyEncrypted = isEncryptedOnDisk(privateKeyPath);
        if (privateKeyEncrypted) {
            log.info("Notary private key file is ENCRYPTED at rest ({})", PassphraseKeyFileCodec.DESCRIPTION);
        }
        this.privateKeyPermissionsNote = hardenPrivateKeyFile(privateKeyPath, privateKeyEncrypted);
        log.info("Notary private key file permissions: {}", privateKeyPermissionsNote);
        this.signer = new BcMlDsaSigner(keyPair);
    }

    public NotarySigner signer() {
        return signer;
    }

    public Path keyDirectory() {
        return keyDir;
    }

    /**
     * What permission hardening the private key file ACTUALLY got on this machine - never assumed,
     * always one of two honest answers, and carrying no key material:
     * <ul>
     *   <li>{@code OWNER_ONLY ...} - the filesystem supports POSIX permissions and the file is now
     *       {@code rw-------};</li>
     *   <li>{@code NOT_HARDENED ...} - this filesystem exposes no POSIX permissions (Windows/NTFS is
     *       the case that matters here: the ceremony runs there), so the file is readable by anything
     *       running as this user and the ONLY thing protecting it at rest is full-disk encryption.
     *       Stated, not silently tolerated.</li>
     * </ul>
     */
    public String privateKeyPermissionsNote() {
        return privateKeyPermissionsNote;
    }

    /**
     * Tightens the private key file to owner-only where the filesystem allows it, and REPORTS what it
     * managed to do, together with whether the file's contents are passphrase-encrypted.
     *
     * <p>The non-POSIX branch deliberately does NOT fall back to {@code File.setWritable(false, ..)}:
     * on Windows that sets the read-only attribute, which does not stop any read at all and does make
     * later maintenance of the directory fail. A fallback that changes nothing about the threat and
     * breaks something else is worse than an honest report.
     */
    private static String hardenPrivateKeyFile(Path privateKeyPath, boolean encrypted) {
        String atRest = encrypted
                ? "Its contents are passphrase-ENCRYPTED (" + PassphraseKeyFileCodec.DESCRIPTION + ")."
                : "Its contents are UNENCRYPTED plain base64 PKCS8 (explicit plaintext opt-in); at rest only "
                        + "full-disk encryption protects it - see README Limits.";
        PosixFileAttributeView posix =
                Files.getFileAttributeView(privateKeyPath, PosixFileAttributeView.class);
        if (posix == null) {
            return "NOT_HARDENED: " + privateKeyPath.getFileSystem().getClass().getSimpleName()
                    + " exposes no POSIX permissions (Windows/NTFS), so this file is readable by "
                    + "anything running as this user. " + atRest;
        }
        try {
            Files.setPosixFilePermissions(privateKeyPath, PosixFilePermissions.fromString("rw-------"));
            return "OWNER_ONLY: rw------- (POSIX). " + atRest;
        } catch (IOException | UnsupportedOperationException e) {
            return "NOT_HARDENED: the filesystem refused the permission change (" + e + "). " + atRest;
        }
    }

    /** True when the private key file on disk is passphrase-encrypted. */
    public boolean privateKeyEncrypted() {
        return privateKeyEncrypted;
    }

    private static String requireEnv() {
        // Accept a JVM system property as a fallback to the OS environment variable: same fail-closed
        // contract (still must be explicitly set to something non-blank), but lets tests and `java -D...`
        // invocations configure this without depending on OS-level env var mutation.
        String env = System.getenv(ENV_VAR);
        return env != null ? env : System.getProperty(ENV_VAR);
    }

    /** The plaintext opt-in: environment variable, else JVM property (it is not a secret), exactly "true". */
    static boolean plaintextKeyAllowed() {
        String env = System.getenv(ALLOW_PLAINTEXT_ENV_VAR);
        return isPlaintextOptIn(env != null ? env : System.getProperty(ALLOW_PLAINTEXT_ENV_VAR));
    }

    /**
     * Exactly "true": no case folding, no trimming - "TRUE" or " true" is NOT the opt-in (gate fix F6, 2026-09-26;
     * the documented contract always said exactly "true", the code used to accept both).
     */
    static boolean isPlaintextOptIn(String value) {
        return "true".equals(value);
    }

    private static boolean isEncryptedOnDisk(Path privateKeyPath) {
        try {
            return PassphraseKeyFileCodec.isEncrypted(Files.readString(privateKeyPath, StandardCharsets.UTF_8));
        } catch (IOException e) {
            throw new UncheckedIOException("Could not read the notary private key file " + privateKeyPath, e);
        }
    }

    private static KeyPair loadExisting(Path privateKeyPath, Path publicKeyPath, KeyPassphraseSource passphraseSource,
                                        boolean allowPlaintextKey) {
        try {
            String privateText = Files.readString(privateKeyPath, StandardCharsets.UTF_8);
            String publicPem = Files.readString(publicKeyPath, StandardCharsets.UTF_8);
            PublicKeyPemCodec.Decoded decoded = PublicKeyPemCodec.decode(publicPem);
            if (!BcMlDsaSigner.ALGORITHM.equals(decoded.algorithm())) {
                throw new IllegalStateException("Key file at " + publicKeyPath + " declares algorithm "
                        + decoded.algorithm() + ", expected " + BcMlDsaSigner.ALGORITHM);
            }
            PublicKey publicKey = BcMlDsaSigner.decodePublicKey(decoded.x509Encoded());
            if (PassphraseKeyFileCodec.isEncrypted(privateText)) {
                // The plaintext opt-in deliberately plays NO part here: an encrypted file never loads without
                // its passphrase.
                return new KeyPair(publicKey, decryptPrivateKey(privateText, privateKeyPath, publicKey, passphraseSource));
            }
            if (!allowPlaintextKey) {
                throw new IllegalStateException("Refusing to start: the notary private key file " + privateKeyPath
                        + " is NOT encrypted. Encrypt it once, in place, with `java -jar notary-app.jar "
                        + EncryptKeyFileCommand.NAME + "` (passphrase from the environment variable "
                        + KeyPassphraseSource.ENV_VAR + " or the terminal prompt, never a command-line argument), "
                        + "then back up the ENCRYPTED file outside your home directory. To run on an unencrypted "
                        + "key anyway (tests, a throwaway demo), set " + ALLOW_PLAINTEXT_ENV_VAR + "=true explicitly.");
            }
            log.warn("UNENCRYPTED notary private key file {} loaded only because {}=true. Anyone who can read this "
                    + "file can sign as the notary. Encrypt it with `java -jar notary-app.jar {}`.",
                    privateKeyPath, ALLOW_PLAINTEXT_ENV_VAR, EncryptKeyFileCommand.NAME);
            byte[] privateBytes = Base64.getDecoder().decode(privateText.trim());
            PrivateKey privateKey = BcMlDsaSigner.decodePrivateKey(privateBytes);
            return new KeyPair(publicKey, privateKey);
        } catch (IOException e) {
            throw new UncheckedIOException("Could not read the existing notary key files in " + privateKeyPath.getParent(), e);
        }
    }

    private static PrivateKey decryptPrivateKey(String privateText, Path privateKeyPath, PublicKey publicKey,
                                                KeyPassphraseSource passphraseSource) {
        char[] passphrase = passphraseSource.passphrase(false);
        if (passphrase == null) {
            throw new IllegalStateException("Refusing to start: the notary private key file " + privateKeyPath
                    + " is ENCRYPTED and no passphrase was given. Set the environment variable "
                    + KeyPassphraseSource.ENV_VAR + " (never a -D or a command-line argument), or start the "
                    + "service from a terminal so it can prompt. " + ALLOW_PLAINTEXT_ENV_VAR
                    + " does not apply to an encrypted file: there is no unencrypted fallback.");
        }
        byte[] pkcs8 = null;
        PrivateKey privateKey;
        try {
            pkcs8 = PassphraseKeyFileCodec.decrypt(privateText, passphrase);
            privateKey = BcMlDsaSigner.decodePrivateKey(pkcs8);
        } catch (PassphraseKeyFileCodec.WrongPassphraseException | IllegalStateException e) {
            if (e instanceof IllegalStateException ise && ise.getMessage() != null
                    && ise.getMessage().startsWith("Unsupported encrypted key file")) {
                throw new IllegalStateException("Refusing to start: " + ise.getMessage());
            }
            throw wrongPassphrase(privateKeyPath);
        } finally {
            Arrays.fill(passphrase, '\0');
            if (pkcs8 != null) {
                Arrays.fill(pkcs8, (byte) 0);
            }
        }
        requireHalvesMatch(new KeyPair(publicKey, privateKey), privateKeyPath);
        return privateKey;
    }

    private static IllegalStateException wrongPassphrase(Path privateKeyPath) {
        return new IllegalStateException("Refusing to start: the passphrase given (environment variable "
                + KeyPassphraseSource.ENV_VAR + " or the prompt) did not decrypt the notary private key file "
                + privateKeyPath + ". Either the passphrase is wrong or the file is damaged; if the passphrase "
                + "is certainly right, restore the ENCRYPTED file from the external backup.");
    }

    /**
     * Signs a fixed probe with the private half and verifies it with the public half. A decryption that
     * produced a key which is not the notary's (wrong passphrase that slipped past the padding check, a
     * file from another directory) is a refusal, never a notary that signs actas nobody can verify.
     */
    static void requireHalvesMatch(KeyPair keyPair, Path privateKeyPath) {
        byte[] probe = "agent-notary key pair consistency probe".getBytes(StandardCharsets.UTF_8);
        boolean matches;
        try {
            matches = BcMlDsaSigner.verifyStatic(probe, new BcMlDsaSigner(keyPair).sign(probe),
                    keyPair.getPublic().getEncoded());
        } catch (RuntimeException e) {
            matches = false;
        }
        if (!matches) {
            throw new IllegalStateException("Refusing to start: the private key in " + privateKeyPath
                    + " does not match " + PUBLIC_KEY_FILE + " in the same directory. Wrong passphrase, or the "
                    + "two files come from different key pairs.");
        }
    }

    private static void persist(KeyPair keyPair, Path privateKeyPath, Path publicKeyPath,
                                KeyPassphraseSource passphraseSource, boolean allowPlaintextKey) {
        char[] passphrase = passphraseSource.passphrase(true);
        String privateText;
        try {
            if (passphrase == null) {
                if (!allowPlaintextKey) {
                    throw new IllegalStateException("Refusing to start: the notary key directory "
                            + privateKeyPath.getParent() + " is empty, so a NEW key pair would be generated, and no "
                            + "passphrase was given to encrypt it. Set the environment variable "
                            + KeyPassphraseSource.ENV_VAR + " (at least " + PassphraseKeyFileCodec.MIN_NEW_PASSPHRASE_LENGTH
                            + " characters; never a -D or a command-line argument) or start from a terminal so "
                            + "it can prompt. For a throwaway key only, set " + ALLOW_PLAINTEXT_ENV_VAR
                            + "=true. Nothing was written.");
                }
                log.warn("Minting an UNENCRYPTED notary private key at {} because {}=true and no passphrase was given.",
                        privateKeyPath, ALLOW_PLAINTEXT_ENV_VAR);
                privateText = Base64.getEncoder().encodeToString(keyPair.getPrivate().getEncoded());
            } else {
                if (passphrase.length < PassphraseKeyFileCodec.MIN_NEW_PASSPHRASE_LENGTH) {
                    throw new IllegalStateException("Refusing to start: a NEW encrypted notary key needs a "
                            + "passphrase of at least " + PassphraseKeyFileCodec.MIN_NEW_PASSPHRASE_LENGTH
                            + " characters; the one given is shorter. Nothing was written.");
                }
                privateText = PassphraseKeyFileCodec.encrypt(keyPair.getPrivate().getEncoded(), passphrase);
            }
        } finally {
            if (passphrase != null) {
                Arrays.fill(passphrase, '\0');
            }
        }
        try {
            // Private key: PKCS8, passphrase-encrypted unless the plaintext opt-in minted it without one; in a
            // file outside the repo. No HSM/KMS yet - Phase 2 work.
            Files.writeString(privateKeyPath, privateText, StandardCharsets.UTF_8);
            Files.writeString(publicKeyPath, PublicKeyPemCodec.encode(BcMlDsaSigner.ALGORITHM, keyPair.getPublic().getEncoded()),
                    StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException("Could not persist the new notary key pair to " + privateKeyPath.getParent(), e);
        }
    }
}
