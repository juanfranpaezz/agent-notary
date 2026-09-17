package com.agentnotary.core.sign;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * ML-DSA-65 (FIPS 204, post-quantum) signer via BouncyCastle {@code bcprov-jdk18on}.
 *
 * <p>REUSED PATTERN, not copied verbatim: this mirrors LedgerMind's {@code MlDsaJournalSigner}
 * (same author, same JCA calls: {@code KeyPairGenerator.getInstance("ML-DSA", "BC")} with
 * {@code MLDSAParameterSpec.ml_dsa_65}, and {@code Signature.getInstance("ML-DSA", "BC")}). The
 * difference from LedgerMind's beta: LedgerMind generates an EPHEMERAL key per process for its demo;
 * agent-notary beta-1 persists the key pair to a file outside the repo (see
 * {@code com.agentnotary.app.keys.NotaryKeyManager}) so the offline CLI can verify actas produced by a
 * PAST process run, not just the one currently in memory.
 *
 * <p>Same honesty note as LedgerMind: {@link #verify} distinguishes "the signature does not close under
 * this key" ({@link SignatureException}, or {@code verify()} returning false — genuine tamper/forgery
 * evidence, returns {@code false}) from "we could not even attempt verification" (corrupt bytes, wrong
 * key encoding, missing provider — a structural failure, NOT tamper evidence, thrown loudly instead of
 * silently reported as a false security verdict).
 */
public final class BcMlDsaSigner implements NotarySigner {

    public static final String ALGORITHM = "ML-DSA-65";
    private static final String JCA_NAME = "ML-DSA";

    static {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private final KeyPair keyPair;

    public BcMlDsaSigner(KeyPair keyPair) {
        this.keyPair = keyPair;
    }

    public static KeyPair generateKeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance(JCA_NAME, "BC");
            generator.initialize(MLDSAParameterSpec.ml_dsa_65);
            return generator.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Could not initialize ML-DSA-65 key generation", e);
        }
    }

    public static PublicKey decodePublicKey(byte[] x509Encoded) {
        try {
            KeyFactory kf = KeyFactory.getInstance(JCA_NAME, "BC");
            return kf.generatePublic(new X509EncodedKeySpec(x509Encoded));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Could not decode an ML-DSA-65 public key", e);
        }
    }

    public static PrivateKey decodePrivateKey(byte[] pkcs8Encoded) {
        try {
            KeyFactory kf = KeyFactory.getInstance(JCA_NAME, "BC");
            return kf.generatePrivate(new PKCS8EncodedKeySpec(pkcs8Encoded));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Could not decode an ML-DSA-65 private key", e);
        }
    }

    @Override
    public String algorithm() {
        return ALGORITHM;
    }

    @Override
    public String publicKeyBase64() {
        return Base64.getEncoder().encodeToString(keyPair.getPublic().getEncoded());
    }

    @Override
    public byte[] sign(byte[] message) {
        try {
            Signature signature = Signature.getInstance(JCA_NAME, "BC");
            signature.initSign(keyPair.getPrivate());
            signature.update(message);
            return signature.sign();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Error signing with ML-DSA-65", e);
        }
    }

    @Override
    public boolean verify(byte[] message, byte[] signature, byte[] publicKeyX509Encoded) {
        return verifyStatic(message, signature, publicKeyX509Encoded);
    }

    /** Static verify usable by the offline CLI, which never has a {@link KeyPair}, only public key bytes read from a file. */
    public static boolean verifyStatic(byte[] message, byte[] signatureBytes, byte[] publicKeyX509Encoded) {
        try {
            PublicKey publicKey = decodePublicKey(publicKeyX509Encoded);
            Signature signature = Signature.getInstance(JCA_NAME, "BC");
            signature.initVerify(publicKey);
            signature.update(message);
            return signature.verify(signatureBytes);
        } catch (SignatureException badSignature) {
            return false;
        } catch (GeneralSecurityException structural) {
            throw new IllegalStateException(
                    "Could not verify the ML-DSA-65 signature (structural failure, not tamper evidence)", structural);
        }
    }
}
