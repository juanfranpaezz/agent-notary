package com.agentnotary.app.keys;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.sign.BcMlDsaSigner;
import java.util.Base64;
import java.util.UUID;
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
}
