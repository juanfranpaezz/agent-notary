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
 *       {@link #privateKeyPermissionsNote()}. This is NOT encryption. The file is still plain base64
 *       PKCS8 and there is deliberately no passphrase scheme here - inventing one would mean
 *       inventing where the passphrase lives, which is the actual unsolved problem. What protects
 *       the key at rest is full-disk encryption of the machine it sits on; README "Limits" says so
 *       in those words.</li>
 * </ul>
 */
@Component
public final class NotaryKeyManager {

    public static final String ENV_VAR = "AGENT_NOTARY_KEY_DIR";
    private static final String PRIVATE_KEY_FILE = "notary-private.key";
    private static final String PUBLIC_KEY_FILE = "notary-public.pem";

    private static final Logger log = LoggerFactory.getLogger(NotaryKeyManager.class);

    private final NotarySigner signer;
    private final Path keyDir;
    private final String privateKeyPermissionsNote;

    public NotaryKeyManager() {
        this(requireEnv());
    }

    /** Package-visible constructor used directly by tests, bypassing {@link System#getenv()}. */
    NotaryKeyManager(String keyDirPath) {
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
            keyPair = loadExisting(privateKeyPath, publicKeyPath);
            log.info("Loaded existing notary ML-DSA-65 key pair from {}", keyDir);
        } else {
            keyPair = BcMlDsaSigner.generateKeyPair();
            persist(keyPair, privateKeyPath, publicKeyPath);
            log.info("Generated a new notary ML-DSA-65 key pair at {}", keyDir);
        }
        this.privateKeyPermissionsNote = hardenPrivateKeyFile(privateKeyPath);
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
     * managed to do. No passphrase scheme is attempted on purpose: a passphrase needs somewhere to
     * live, and inventing that here would move the secret rather than protect it.
     *
     * <p>The non-POSIX branch deliberately does NOT fall back to {@code File.setWritable(false, ..)}:
     * on Windows that sets the read-only attribute, which does not stop any read at all and does make
     * later maintenance of the directory fail. A fallback that changes nothing about the threat and
     * breaks something else is worse than an honest report.
     */
    private static String hardenPrivateKeyFile(Path privateKeyPath) {
        PosixFileAttributeView posix =
                Files.getFileAttributeView(privateKeyPath, PosixFileAttributeView.class);
        if (posix == null) {
            return "NOT_HARDENED: " + privateKeyPath.getFileSystem().getClass().getSimpleName()
                    + " exposes no POSIX permissions (Windows/NTFS), so this file is readable by "
                    + "anything running as this user. At rest it is protected by full-disk encryption "
                    + "alone - see README Limits.";
        }
        try {
            Files.setPosixFilePermissions(privateKeyPath, PosixFilePermissions.fromString("rw-------"));
            return "OWNER_ONLY: rw------- (POSIX). The file is still unencrypted plain base64 PKCS8.";
        } catch (IOException | UnsupportedOperationException e) {
            return "NOT_HARDENED: the filesystem refused the permission change (" + e + ").";
        }
    }

    private static String requireEnv() {
        // Accept a JVM system property as a fallback to the OS environment variable: same fail-closed
        // contract (still must be explicitly set to something non-blank), but lets tests and `java -D...`
        // invocations configure this without depending on OS-level env var mutation.
        String env = System.getenv(ENV_VAR);
        return env != null ? env : System.getProperty(ENV_VAR);
    }

    private static KeyPair loadExisting(Path privateKeyPath, Path publicKeyPath) {
        try {
            byte[] privateBytes = Base64.getDecoder().decode(Files.readString(privateKeyPath, StandardCharsets.UTF_8).trim());
            String publicPem = Files.readString(publicKeyPath, StandardCharsets.UTF_8);
            PublicKeyPemCodec.Decoded decoded = PublicKeyPemCodec.decode(publicPem);
            if (!BcMlDsaSigner.ALGORITHM.equals(decoded.algorithm())) {
                throw new IllegalStateException("Key file at " + publicKeyPath + " declares algorithm "
                        + decoded.algorithm() + ", expected " + BcMlDsaSigner.ALGORITHM);
            }
            PrivateKey privateKey = BcMlDsaSigner.decodePrivateKey(privateBytes);
            PublicKey publicKey = BcMlDsaSigner.decodePublicKey(decoded.x509Encoded());
            return new KeyPair(publicKey, privateKey);
        } catch (IOException e) {
            throw new UncheckedIOException("Could not read the existing notary key files in " + privateKeyPath.getParent(), e);
        }
    }

    private static void persist(KeyPair keyPair, Path privateKeyPath, Path publicKeyPath) {
        try {
            // Private key: base64 of its PKCS8 encoding, in a file outside the repo. Beta-1 limit (see
            // README "Limits"): no OS-level file permission hardening and no HSM/KMS yet — Phase 2 work.
            Files.writeString(privateKeyPath, Base64.getEncoder().encodeToString(keyPair.getPrivate().getEncoded()),
                    StandardCharsets.UTF_8);
            Files.writeString(publicKeyPath, PublicKeyPemCodec.encode(BcMlDsaSigner.ALGORITHM, keyPair.getPublic().getEncoded()),
                    StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException("Could not persist the new notary key pair to " + privateKeyPath.getParent(), e);
        }
    }
}
