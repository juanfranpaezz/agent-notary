package com.agentnotary.app.keys;

import com.agentnotary.core.sign.PublicKeyPemCodec;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/** Exposes the notary's PUBLIC key only, in the exact PEM-like format {@code acta-verify-cli} reads. */
@RestController
public class NotaryKeyController {

    private final NotaryKeyManager keyManager;

    public NotaryKeyController(NotaryKeyManager keyManager) {
        this.keyManager = keyManager;
    }

    @GetMapping(value = "/api/notary/public-key", produces = MediaType.TEXT_PLAIN_VALUE)
    public String publicKeyPem() {
        return PublicKeyPemCodec.encode(keyManager.signer().algorithm(),
                java.util.Base64.getDecoder().decode(keyManager.signer().publicKeyBase64()));
    }
}
