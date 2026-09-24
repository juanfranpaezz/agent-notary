package com.agentnotary.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * FIX 1 of 2026-09-24, SDK side: the key comes from the constructor or the environment variable
 * {@code FIDEZ_API_KEY} (never argv), goes out as {@code Authorization: Bearer} on every write, a keyless
 * write fails CLIENT-SIDE before any network call, and reads need no key. The stub notary records every
 * request it receives, so "no network call" is measured, not assumed. Keys are synthetic, in memory.
 */
class FidezClientCredentialTest {

    private HttpServer server;
    private final List<String> authorizationHeaders = new CopyOnWriteArrayList<>();

    @AfterEach
    void stop() {
        if (server != null) {
            server.stop(0);
        }
    }

    private URI stubAnswering(int status, String body) throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        server.createContext("/", exchange -> {
            exchange.getRequestBody().readAllBytes();
            authorizationHeaders.add(String.valueOf(exchange.getRequestHeaders().getFirst("Authorization")));
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(status, bytes.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(bytes);
            }
        });
        server.start();
        return URI.create("http://127.0.0.1:" + server.getAddress().getPort());
    }

    private static ObjectNode validAction() {
        ObjectNode action = FidezClient.object();
        action.put("mandateId", "mandate-stub-1");
        action.put("mandateVersion", 1);
        action.put("actionType", "pay");
        action.put("counterpartyId", "vendor-stub");
        action.put("amountMinor", 4_000L);
        action.put("currency", "USD");
        action.put("clientActionRef", "ref-" + UUID.randomUUID());
        return action;
    }

    @Test
    void aWriteWithNoKey_failsClientSide_withNoNetworkCall() throws IOException {
        FidezClient client = new FidezClient(stubAnswering(201, "{}"), (String) null);
        FidezClient.FidezMissingCredentialException e = assertThrows(
                FidezClient.FidezMissingCredentialException.class, () -> client.submitAction(validAction()));
        assertTrue(e.getMessage().contains(FidezClient.API_KEY_ENV), e.getMessage());
        assertEquals(0, authorizationHeaders.size(), "the keyless write must never reach the wire");
    }

    @Test
    void aBlankKey_isTreatedAsNoKey() throws IOException {
        FidezClient client = new FidezClient(stubAnswering(201, "{}"), "   ");
        assertThrows(FidezClient.FidezMissingCredentialException.class, () -> client.submitAction(validAction()));
        assertEquals(0, authorizationHeaders.size());
    }

    /** FIRES the other way: with a key, the write goes out carrying it, and no failure message echoes it. */
    @Test
    void aWriteWithAKey_sendsItAsBearer_andNeverEchoesIt() throws IOException {
        String key = "synthetic-" + UUID.randomUUID() + "-" + UUID.randomUUID();
        FidezClient client = new FidezClient(stubAnswering(401, "{\"code\":\"API_KEY_REQUIRED\",\"message\":\"no\"}"), key);
        FidezClient.FidezCallFailure refused =
                assertThrows(FidezClient.FidezCallFailure.class, () -> client.submitAction(validAction()));
        assertEquals(List.of("Bearer " + key), authorizationHeaders);
        assertEquals(401, refused.httpStatus());
        assertFalse(String.valueOf(refused.getMessage()).contains(key), "a failure must not echo the key");
    }

    /** FLIPPED in round 2 (2026-09-24): getActa now needs the key (FidezClientReadCredentialTest). The one read
     *  that needs no key is the public key: it still goes out with no Authorization header. */
    @Test
    void thePublicKeyReadWithNoKey_stillGoesOut() throws IOException {
        FidezClient client = new FidezClient(stubAnswering(404, "{\"code\":\"NOT_FOUND\",\"message\":\"no\"}"), (String) null);
        assertThrows(FidezClient.FidezCallFailure.class, client::notaryPublicKeyPem);
        assertEquals(List.of("null"), authorizationHeaders);
    }
}
