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
 */
@Component
public final class NotaryKeyManager {

    public static final String ENV_VAR = "AGENT_NOTARY_KEY_DIR";
    private static final String PRIVATE_KEY_FILE = "notary-private.key";
    private static final String PUBLIC_KEY_FILE = "notary-public.pem";

    private static final Logger log = LoggerFactory.getLogger(NotaryKeyManager.class);

    private final NotarySigner signer;
    private final Path keyDir;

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
        KeyPair keyPair;
        if (Files.exists(privateKeyPath) && Files.exists(publicKeyPath)) {
            keyPair = loadExisting(privateKeyPath, publicKeyPath);
            log.info("Loaded existing notary ML-DSA-65 key pair from {}", keyDir);
        } else {
            keyPair = BcMlDsaSigner.generateKeyPair();
            persist(keyPair, privateKeyPath, publicKeyPath);
            log.info("Generated a new notary ML-DSA-65 key pair at {}", keyDir);
        }
        this.signer = new BcMlDsaSigner(keyPair);
    }

    public NotarySigner signer() {
        return signer;
    }

    public Path keyDirectory() {
        return keyDir;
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
