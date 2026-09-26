package com.agentnotary.app.keys;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.EncryptedPrivateKeyInfo;
import org.bouncycastle.asn1.pkcs.EncryptionScheme;
import org.bouncycastle.asn1.pkcs.KeyDerivationFunc;
import org.bouncycastle.asn1.pkcs.PBES2Parameters;
import org.bouncycastle.asn1.pkcs.PBKDF2Params;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;

/**
 * Encrypts / decrypts the notary's PKCS#8 private key with a passphrase, as a standard PKCS#8
 * {@code EncryptedPrivateKeyInfo} (RFC 5958) using PBES2 (RFC 8018): PBKDF2-HMAC-SHA256 with
 * {@value #PBKDF2_ITERATIONS} iterations and a 16-byte random salt, then AES-256-CBC with a 16-byte
 * random IV. The file is PEM-armoured as {@code -----BEGIN ENCRYPTED PRIVATE KEY-----}.
 *
 * <p><b>Why this construction and not a home-made AES-GCM wrapper.</b> It is the format mainstream
 * tools already read: OpenSSL decrypts it with {@code openssl pkey -in notary-private.key -passin
 * env:VAR}, so the ENCRYPTED backup stays recoverable even if this program is gone, and an independent
 * tool can check what we wrote. Only the JDK's own primitives do the cryptography
 * ({@code PBKDF2WithHmacSHA256}, {@code AES/CBC/PKCS5Padding}); Bouncy Castle bcprov - already a
 * dependency, for ML-DSA - only builds and parses the ASN.1 structure. PBKDF2 is not memory-hard (scrypt
 * would be); the JDK has no scrypt, and the real defence against guessing is a long passphrase, which
 * is why a NEW encrypted file refuses one shorter than {@value #MIN_NEW_PASSPHRASE_LENGTH} characters.
 * CBC has no integrity tag: a wrong passphrase is caught by the padding check almost always and, for
 * the rest, by the caller decoding the key and checking it against {@code notary-public.pem}.
 * A file whose iteration count is BELOW {@value #PBKDF2_ITERATIONS} is refused as unsupported, never loaded
 * (gate fix F2, 2026-09-26); a higher count is accepted, and there is no upper bound (it only slows the start).
 *
 * <p>No method here logs, prints or puts a passphrase or key byte into an exception message.
 */
final class PassphraseKeyFileCodec {

    static final String BEGIN = "-----BEGIN ENCRYPTED PRIVATE KEY-----";
    static final String END = "-----END ENCRYPTED PRIVATE KEY-----";
    /** OWASP Password Storage Cheat Sheet figure for PBKDF2-HMAC-SHA256 (2023). */
    static final int PBKDF2_ITERATIONS = 600_000;
    static final int MIN_NEW_PASSPHRASE_LENGTH = 12;
    static final String DESCRIPTION = "PKCS#8 PBES2: PBKDF2-HMAC-SHA256 x" + PBKDF2_ITERATIONS + ", AES-256-CBC";

    private static final int SALT_BYTES = 16;
    private static final int IV_BYTES = 16;
    private static final int AES_256_KEY_BYTES = 32;
    private static final SecureRandom RANDOM = new SecureRandom();

    /** The passphrase did not decrypt the file. Deliberately carries no detail at all. */
    static final class WrongPassphraseException extends Exception {
        WrongPassphraseException() {
            super("the passphrase did not decrypt the key file");
        }
    }

    private PassphraseKeyFileCodec() {
    }

    /** True when the file text is our PEM-armoured EncryptedPrivateKeyInfo, false for the legacy plain base64 PKCS8. */
    static boolean isEncrypted(String fileText) {
        return fileText.strip().startsWith(BEGIN);
    }

    static String encrypt(byte[] pkcs8PrivateKey, char[] passphrase) {
        byte[] salt = randomBytes(SALT_BYTES);
        byte[] iv = randomBytes(IV_BYTES);
        byte[] ciphertext;
        SecretKeySpec aesKey = derive(passphrase, salt, PBKDF2_ITERATIONS);
        try {
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.ENCRYPT_MODE, aesKey, new IvParameterSpec(iv));
            ciphertext = cipher.doFinal(pkcs8PrivateKey);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES-256-CBC is unavailable in this JVM", e);
        }
        AlgorithmIdentifier prf = new AlgorithmIdentifier(PKCSObjectIdentifiers.id_hmacWithSHA256, DERNull.INSTANCE);
        PBES2Parameters pbes2 = new PBES2Parameters(
                new KeyDerivationFunc(PKCSObjectIdentifiers.id_PBKDF2,
                        new PBKDF2Params(salt, PBKDF2_ITERATIONS, AES_256_KEY_BYTES, prf)),
                new EncryptionScheme(NISTObjectIdentifiers.id_aes256_CBC, new DEROctetString(iv)));
        EncryptedPrivateKeyInfo info = new EncryptedPrivateKeyInfo(
                new AlgorithmIdentifier(PKCSObjectIdentifiers.id_PBES2, pbes2), ciphertext);
        try {
            String body = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                    .encodeToString(info.getEncoded("DER"));
            return BEGIN + "\n" + body + "\n" + END + "\n";
        } catch (java.io.IOException e) {
            throw new IllegalStateException("Could not DER-encode the encrypted key", e);
        }
    }

    /**
     * Returns the PKCS8 bytes. Throws {@link WrongPassphraseException} when the passphrase does not
     * decrypt the file, and {@link IllegalStateException} when the file is damaged or is not the one
     * scheme this codec accepts (PBES2 + PBKDF2-HMAC-SHA256 + AES-256-CBC).
     */
    static byte[] decrypt(String fileText, char[] passphrase) throws WrongPassphraseException {
        EncryptedPrivateKeyInfo info;
        try {
            String body = fileText.strip();
            if (!body.startsWith(BEGIN) || !body.endsWith(END)) {
                throw new IllegalArgumentException("missing ENCRYPTED PRIVATE KEY armour");
            }
            body = body.substring(BEGIN.length(), body.length() - END.length()).replaceAll("\\s", "");
            info = EncryptedPrivateKeyInfo.getInstance(Base64.getDecoder().decode(body));
        } catch (RuntimeException e) {
            throw new IllegalStateException("The encrypted key file is damaged: it is not a readable "
                    + "PEM EncryptedPrivateKeyInfo.");
        }
        AlgorithmIdentifier scheme = info.getEncryptionAlgorithm();
        requireSupported(PKCSObjectIdentifiers.id_PBES2.equals(scheme.getAlgorithm()), "not PBES2");
        PBES2Parameters pbes2 = PBES2Parameters.getInstance(scheme.getParameters());
        KeyDerivationFunc kdf = pbes2.getKeyDerivationFunc();
        requireSupported(PKCSObjectIdentifiers.id_PBKDF2.equals(kdf.getAlgorithm()), "KDF is not PBKDF2");
        PBKDF2Params kdfParams = PBKDF2Params.getInstance(kdf.getParameters());
        requireSupported(PKCSObjectIdentifiers.id_hmacWithSHA256.equals(kdfParams.getPrf().getAlgorithm()),
                "PBKDF2 PRF is not HMAC-SHA256");
        requireSupported(kdfParams.getKeyLength() == null || kdfParams.getKeyLength().intValue() == AES_256_KEY_BYTES,
                "PBKDF2 key length is not 32 bytes");
        EncryptionScheme cipherScheme = pbes2.getEncryptionScheme();
        requireSupported(NISTObjectIdentifiers.id_aes256_CBC.equals(cipherScheme.getAlgorithm()),
                "cipher is not AES-256-CBC");
        byte[] iv = ASN1OctetString.getInstance(cipherScheme.getParameters()).getOctets();
        int iterations;
        try {
            iterations = kdfParams.getIterationCount().intValueExact();
        } catch (ArithmeticException e) {
            throw new IllegalStateException("Unsupported encrypted key file: iteration count out of range.");
        }
        // Gate fix F2 (2026-09-26): a lower count used to load in silence - e.g. the key re-encrypted by OpenSSL at
        // its default of 2048, or at 1 - quietly cutting the cost of an offline guess. Higher counts are accepted.
        requireSupported(iterations >= PBKDF2_ITERATIONS,
                "iteration count " + iterations + " is below " + PBKDF2_ITERATIONS);
        SecretKeySpec aesKey = derive(passphrase, kdfParams.getSalt(), iterations);
        try {
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.DECRYPT_MODE, aesKey, new IvParameterSpec(iv));
            return cipher.doFinal(info.getEncryptedData());
        } catch (BadPaddingException | IllegalBlockSizeException e) {
            throw new WrongPassphraseException();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES-256-CBC is unavailable in this JVM", e);
        }
    }

    private static SecretKeySpec derive(char[] passphrase, byte[] salt, int iterations) {
        PBEKeySpec spec = new PBEKeySpec(passphrase, salt, iterations, AES_256_KEY_BYTES * 8);
        byte[] raw = null;
        try {
            raw = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
            return new SecretKeySpec(raw, "AES");
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("PBKDF2WithHmacSHA256 is unavailable in this JVM", e);
        } finally {
            spec.clearPassword();
            if (raw != null) {
                Arrays.fill(raw, (byte) 0);
            }
        }
    }

    private static void requireSupported(boolean ok, String what) {
        if (!ok) {
            throw new IllegalStateException("Unsupported encrypted key file (" + what + "). Only " + DESCRIPTION
                    + " is accepted.");
        }
    }

    private static byte[] randomBytes(int n) {
        byte[] b = new byte[n];
        RANDOM.nextBytes(b);
        return b;
    }
}
