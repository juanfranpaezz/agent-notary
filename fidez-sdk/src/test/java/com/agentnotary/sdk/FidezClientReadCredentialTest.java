package com.agentnotary.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Round 2 of 2026-09-24 (owner's third fix): the notary now requires the principal's key on every read of
 * principal data, so {@link FidezClient#getActa} sends {@code Authorization: Bearer <key>} and, with no key,
 * fails client-side BEFORE the wire. The public-key read stays keyless (offline verification needs no key).
 * A counting stub server stands in for the notary. The key is synthetic, in memory, never printed.
 */
class FidezClientReadCredentialTest {

    private HttpServer server;
    private final List<String> authorizationHeaders = Collections.synchronizedList(new ArrayList<>());

    @BeforeEach
    void start() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            authorizationHeaders.add(String.valueOf(exchange.getRequestHeaders().getFirst("Authorization")));
            byte[] body = "{\"code\":\"STUB\",\"message\":\"stub\"}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(404, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private URI uri() {
        return URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/");
    }

    private static String syntheticKey() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    @Test
    void getActaWithNoKeyFailsBeforeTheWire() {
        FidezClient client = new FidezClient(uri(), HttpClient.newHttpClient(), null);
        assertThrows(FidezClient.FidezMissingCredentialException.class, () -> client.getActa("acta-x"));
        assertEquals(0, authorizationHeaders.size(), "a keyless read of principal data must not reach the wire");
    }

    @Test
    void getActaWithAKeySendsExactlyTheBearerHeader() {
        String key = syntheticKey();
        FidezClient client = new FidezClient(uri(), HttpClient.newHttpClient(), key);
        assertThrows(RuntimeException.class, () -> client.getActa("acta-x"));
        assertEquals(1, authorizationHeaders.size());
        assertTrue(("Bearer " + key).equals(authorizationHeaders.get(0)), "the header must be exactly Bearer + the key (value not printed)");
    }

    @Test
    void thePublicKeyReadStaysKeyless() {
        FidezClient client = new FidezClient(uri(), HttpClient.newHttpClient(), syntheticKey());
        assertThrows(RuntimeException.class, client::notaryPublicKeyPem);
        assertEquals(1, authorizationHeaders.size());
        assertEquals("null", authorizationHeaders.get(0), "the public key needs no credential; none is sent");
    }
}
