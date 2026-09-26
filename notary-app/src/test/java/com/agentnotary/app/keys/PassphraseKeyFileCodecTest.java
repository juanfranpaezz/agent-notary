package com.agentnotary.app.keys;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.sign.BcMlDsaSigner;
import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import javax.crypto.Cipher;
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
import org.junit.jupiter.api.Test;

/** Both outcomes of the passphrase codec on a real ML-DSA-65 PKCS8 key. Passphrases are random per run. */
class PassphraseKeyFileCodecTest {

    private static char[] randomPassphrase() {
        return ("codec-test-" + UUID.randomUUID()).toCharArray();
    }

    @Test
    void rightPassphrase_decryptsToTheSamePkcs8Bytes() throws Exception {
        byte[] pkcs8 = BcMlDsaSigner.generateKeyPair().getPrivate().getEncoded();
        char[] passphrase = randomPassphrase();

        String file = PassphraseKeyFileCodec.encrypt(pkcs8, passphrase);

        assertTrue(file.startsWith(PassphraseKeyFileCodec.BEGIN), "PEM armour expected");
        assertTrue(PassphraseKeyFileCodec.isEncrypted(file));
        assertArrayEquals(pkcs8, PassphraseKeyFileCodec.decrypt(file, passphrase));
    }

    @Test
    void wrongPassphrase_isRefused_andTheRightOneStillWorks() throws Exception {
        byte[] pkcs8 = BcMlDsaSigner.generateKeyPair().getPrivate().getEncoded();
        char[] right = randomPassphrase();
        String file = PassphraseKeyFileCodec.encrypt(pkcs8, right);

        assertThrows(PassphraseKeyFileCodec.WrongPassphraseException.class,
                () -> PassphraseKeyFileCodec.decrypt(file, randomPassphrase()));
        assertArrayEquals(pkcs8, PassphraseKeyFileCodec.decrypt(file, right));
    }

    @Test
    void legacyPlainBase64File_isNotTakenForEncrypted() {
        byte[] pkcs8 = BcMlDsaSigner.generateKeyPair().getPrivate().getEncoded();
        assertFalse(PassphraseKeyFileCodec.isEncrypted(Base64.getEncoder().encodeToString(pkcs8)));
    }

    @Test
    void saltAndIvAreFreshEachTime_soTwoEncryptionsDiffer_andBothDecrypt() throws Exception {
        byte[] pkcs8 = BcMlDsaSigner.generateKeyPair().getPrivate().getEncoded();
        char[] passphrase = randomPassphrase();
        String a = PassphraseKeyFileCodec.encrypt(pkcs8, passphrase);
        String b = PassphraseKeyFileCodec.encrypt(pkcs8, passphrase);

        assertNotEquals(a, b);
        assertArrayEquals(pkcs8, PassphraseKeyFileCodec.decrypt(a, passphrase));
        assertArrayEquals(pkcs8, PassphraseKeyFileCodec.decrypt(b, passphrase));
    }

    @Test
    void damagedFile_isAnIllegalState_notAWrongPassphrase() {
        String damaged = PassphraseKeyFileCodec.BEGIN + "\nnot-base64-!!\n" + PassphraseKeyFileCodec.END + "\n";
        assertThrows(IllegalStateException.class, () -> PassphraseKeyFileCodec.decrypt(damaged, randomPassphrase()));
    }

    /**
     * Gate fix F3 (2026-09-26): the round-trip tests above pass for a codec that uses one iteration, a fixed IV
     * or a fixed salt. This one parses the ASN.1 and pins every documented parameter against LITERALS (not the
     * codec's own constants), and checks salt and IV for freshness EACH ON ITS OWN.
     */
    @Test
    void theFileCarriesExactlyTheDocumentedPbes2Parameters_andSaltAndIvAreEachFreshPerFile() {
        byte[] pkcs8 = BcMlDsaSigner.generateKeyPair().getPrivate().getEncoded();
        char[] passphrase = randomPassphrase();
        Pbes2Fields a = parse(PassphraseKeyFileCodec.encrypt(pkcs8, passphrase));
        Pbes2Fields b = parse(PassphraseKeyFileCodec.encrypt(pkcs8, passphrase));

        for (Pbes2Fields f : List.of(a, b)) {
            assertEquals("1.2.840.113549.1.5.13", f.scheme(), "PBES2");
            assertEquals("1.2.840.113549.1.5.12", f.kdf(), "PBKDF2");
            assertEquals("1.2.840.113549.2.9", f.prf(), "hmacWithSHA256");
            assertEquals(BigInteger.valueOf(600_000), f.iterations(), "PBKDF2 iterations");
            assertEquals(BigInteger.valueOf(32), f.keyLength(), "PBKDF2 key length (bytes)");
            assertEquals(16, f.salt().length, "salt length");
            assertEquals("2.16.840.1.101.3.4.1.42", f.cipher(), "aes256-CBC");
            assertEquals(16, f.iv().length, "IV length");
        }
        assertFalse(Arrays.equals(a.salt(), b.salt()), "the salt must be fresh for every file");
        assertFalse(Arrays.equals(a.iv(), b.iv()), "the IV must be fresh for every file");
    }

    /**
     * Gate fix F2 (2026-09-26): a file whose iteration count is below 600,000 - for example the notary key
     * re-encrypted by OpenSSL at its default of 2048, or at 1 - is refused as unsupported, never loaded in
     * silence. The builder's own positive control: at the full count the same builder's file decrypts.
     */
    @Test
    void iterationCountBelow600000_isRefusedAsUnsupported_evenWithTheRightPassphrase() throws Exception {
        byte[] pkcs8 = BcMlDsaSigner.generateKeyPair().getPrivate().getEncoded();
        char[] passphrase = randomPassphrase();
        assertArrayEquals(pkcs8, PassphraseKeyFileCodec.decrypt(pbes2File(pkcs8, passphrase, 600_000), passphrase),
                "builder control: at the full iteration count the file must decrypt");

        for (int weak : new int[] {1, 2048, 599_999}) {
            String file = pbes2File(pkcs8, passphrase, weak);
            IllegalStateException ex = assertThrows(IllegalStateException.class,
                    () -> PassphraseKeyFileCodec.decrypt(file, passphrase), "iterations " + weak);
            assertTrue(ex.getMessage().startsWith("Unsupported encrypted key file"), ex.getMessage());
            assertTrue(ex.getMessage().contains("iteration count"), ex.getMessage());
            assertFalse(ex.getMessage().contains(new String(passphrase)));
        }
    }

    record Pbes2Fields(String scheme, String kdf, String prf, BigInteger iterations, BigInteger keyLength,
                       byte[] salt, String cipher, byte[] iv) {
    }

    static Pbes2Fields parse(String file) {
        String body = file.strip();
        body = body.substring(PassphraseKeyFileCodec.BEGIN.length(), body.length() - PassphraseKeyFileCodec.END.length())
                .replaceAll("\\s", "");
        EncryptedPrivateKeyInfo info = EncryptedPrivateKeyInfo.getInstance(Base64.getDecoder().decode(body));
        AlgorithmIdentifier scheme = info.getEncryptionAlgorithm();
        PBES2Parameters pbes2 = PBES2Parameters.getInstance(scheme.getParameters());
        PBKDF2Params kdf = PBKDF2Params.getInstance(pbes2.getKeyDerivationFunc().getParameters());
        return new Pbes2Fields(scheme.getAlgorithm().getId(), pbes2.getKeyDerivationFunc().getAlgorithm().getId(),
                kdf.getPrf().getAlgorithm().getId(), kdf.getIterationCount(), kdf.getKeyLength(), kdf.getSalt(),
                pbes2.getEncryptionScheme().getAlgorithm().getId(),
                ASN1OctetString.getInstance(pbes2.getEncryptionScheme().getParameters()).getOctets());
    }

    /**
     * Builds a standard PBES2 file with a CHOSEN iteration count, the way a third-party tool (OpenSSL) would:
     * JDK PBKDF2-HMAC-SHA256 + AES-256-CBC, Bouncy Castle only for the ASN.1. Test-side only.
     */
    static String pbes2File(byte[] pkcs8, char[] passphrase, int iterations) throws Exception {
        SecureRandom random = new SecureRandom();
        byte[] salt = new byte[16];
        byte[] iv = new byte[16];
        random.nextBytes(salt);
        random.nextBytes(iv);
        byte[] key = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                .generateSecret(new PBEKeySpec(passphrase, salt, iterations, 256)).getEncoded();
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
        PBES2Parameters pbes2 = new PBES2Parameters(
                new KeyDerivationFunc(PKCSObjectIdentifiers.id_PBKDF2, new PBKDF2Params(salt, iterations, 32,
                        new AlgorithmIdentifier(PKCSObjectIdentifiers.id_hmacWithSHA256, DERNull.INSTANCE))),
                new EncryptionScheme(NISTObjectIdentifiers.id_aes256_CBC, new DEROctetString(iv)));
        byte[] der = new EncryptedPrivateKeyInfo(new AlgorithmIdentifier(PKCSObjectIdentifiers.id_PBES2, pbes2),
                cipher.doFinal(pkcs8)).getEncoded("DER");
        return PassphraseKeyFileCodec.BEGIN + "\n" + Base64.getMimeEncoder().encodeToString(der) + "\n"
                + PassphraseKeyFileCodec.END + "\n";
    }
}
