package com.agentnotary.core.sign;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.security.KeyPair;
import org.junit.jupiter.api.Test;

class PublicKeyPemCodecTest {

    @Test
    void encodeThenDecode_roundTrips() {
        KeyPair keyPair = BcMlDsaSigner.generateKeyPair();
        byte[] encoded = keyPair.getPublic().getEncoded();

        String pem = PublicKeyPemCodec.encode("ML-DSA-65", encoded);
        PublicKeyPemCodec.Decoded decoded = PublicKeyPemCodec.decode(pem);

        assertEquals("ML-DSA-65", decoded.algorithm());
        assertArrayEquals(encoded, decoded.x509Encoded());
    }

    @Test
    void decode_missingMarkers_throws() {
        assertThrows(IllegalArgumentException.class, () -> PublicKeyPemCodec.decode("not a pem file"));
    }
}
