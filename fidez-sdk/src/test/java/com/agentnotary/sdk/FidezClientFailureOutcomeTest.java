package com.agentnotary.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * What the client SAYS when the notary answers something other than the success status - driven
 * against a stub server that returns exactly the status and body each case needs.
 *
 * <p><b>Why this class exists.</b> {@code submitAction} used to end every non-201 with the words
 * "nothing was posted to the ledger and no acta exists". For a 4xx that is true: the notary refused
 * the input. For a 500 that arrives AFTER the ledger write it is the opposite of what may have
 * happened, and a caller who believes it retries and pays twice. A client for a system that moves
 * money may only assert the outcome it can actually know.
 *
 * <p>Nothing here needs the real notary: the point is the statuses the real notary is NOT expected to
 * produce, which is precisely why they are hard to provoke against it.
 */
class FidezClientFailureOutcomeTest {

    private HttpServer server;

    @AfterEach
    void stopServer() {
        if (server != null) {
            server.stop(0);
            server = null;
        }
    }

    /** A notary stand-in that answers every path with one status and one body. */
    private FidezClient clientAnswering(int status, String body, String contentType) {
        try {
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            server.createContext("/", exchange -> {
                exchange.getRequestBody().readAllBytes();
                exchange.getResponseHeaders().add("Content-Type", contentType);
                exchange.sendResponseHeaders(status, bytes.length);
                try (OutputStream out = exchange.getResponseBody()) {
                    out.write(bytes);
                }
            });
            server.start();
            // 2026-09-24 (FIX 1): writes now need an API key; a synthetic in-memory one, the stub ignores it.
            return new FidezClient(URI.create("http://127.0.0.1:" + server.getAddress().getPort()),
                    "synthetic-" + java.util.UUID.randomUUID() + "-" + java.util.UUID.randomUUID());
        } catch (IOException e) {
            throw new UncheckedIOException("could not start the stub notary", e);
        }
    }

    private static ObjectNode validAction(String clientActionRef) {
        ObjectNode action = FidezClient.object();
        action.put("mandateId", "mandate-stub-1");
        action.put("mandateVersion", 1);
        action.put("actionType", "pay");
        action.put("counterpartyId", "vendor-stub");
        action.put("amountMinor", 4_000L);
        action.put("currency", "USD");
        action.put("clientActionRef", clientActionRef);
        return action;
    }

    private static ObjectNode validMandateRequest() {
        ObjectNode mandate = FidezClient.object();
        mandate.put("principalId", "acme-stub");
        mandate.put("agentId", "agent-stub");
        mandate.put("validFrom", "2026-01-01T00:00:00Z");
        mandate.put("validUntil", "2027-01-01T00:00:00Z");
        mandate.put("perTransactionMaxMinor", 100_000L);
        mandate.put("perDayMaxMinor", 900_000L);
        mandate.putArray("allowedCurrencies").add("USD");
        mandate.put("openingBalanceMinor", 1_000_000L);
        return mandate;
    }

    // ------------------------------------------------------------------ A1: the claim it can know

    @Test
    @DisplayName("a 500 does NOT claim nothing was posted - it reports the outcome as UNKNOWN")
    void serverErrorDoesNotClaimNothingWasPosted() {
        FidezClient client = clientAnswering(500, "{\"error\":\"boom\"}", "application/json");
        FidezClient.FidezOutcomeUnknownException thrown = assertThrows(
                FidezClient.FidezOutcomeUnknownException.class, () -> client.submitAction(validAction("ref-500")));
        String message = String.valueOf(thrown.getMessage());
        assertEquals(500, thrown.httpStatus(), "the status has to be readable without parsing the message");
        assertEquals("{\"error\":\"boom\"}", thrown.responseBody(),
                "the RAW body has to be readable without parsing the message");
        assertEquals("ref-500", thrown.clientActionRef(),
                "the idempotency key that was sent is what the caller asks the notary with afterwards");
        assertFalse(message.contains("nothing was posted to the ledger"),
                "after a 5xx the client CANNOT know the write did not land - this is the double-debit "
                        + "sentence, and it was asserted here: " + message);
        assertTrue(message.contains("UNKNOWN"), "a 5xx must be reported as an UNKNOWN outcome: " + message);
        assertTrue(message.contains("500"), "the status must be in the message: " + message);
        assertTrue(message.contains("boom"), "the raw body must be kept: " + message);
        assertTrue(message.contains("ref-500"),
                "the clientActionRef that was SENT is what lets the caller ask later whether the action "
                        + "landed, so the exception has to carry it: " + message);
    }

    @Test
    @DisplayName("a 200, a 202 and a 302 are unknown outcomes too, not refusals")
    void nonRefusalStatusesAreUnknownNotRefused() {
        for (int status : new int[] {200, 202, 302}) {
            FidezClient accepted = clientAnswering(status, "{\"queued\":true}", "application/json");
            RuntimeException thrown = assertThrows(RuntimeException.class,
                    () -> accepted.submitAction(validAction("ref-" + status)));
            String message = String.valueOf(thrown.getMessage());
            assertFalse(message.contains("nothing was posted to the ledger"),
                    "HTTP " + status + " is not a refusal and the client cannot claim one: " + message);
            assertTrue(message.contains("UNKNOWN"), "HTTP " + status + " must be UNKNOWN: " + message);
            stopServer();
        }
    }

    @Test
    @DisplayName("a 4xx KEEPS the refusal wording - there the client really does know")
    void fourXxKeepsTheRefusalWording() {
        FidezClient client = clientAnswering(400,
                "{\"code\":\"MALFORMED_ACTION\",\"message\":\"currency is required\"}", "application/json");
        FidezClient.FidezRefusedException refused = assertThrows(FidezClient.FidezRefusedException.class,
                () -> client.submitAction(validAction("ref-400")));
        assertTrue(refused.getMessage().contains("nothing was posted to the ledger and no acta exists"),
                "a 4xx refusal is the one case where the client DOES know nothing was written, and that "
                        + "sentence is load-bearing for the caller: " + refused.getMessage());
        assertEquals(400, refused.httpStatus());
    }

    // ------------------------------------------------- A6: one exception family, whatever you called

    @Test
    @DisplayName("getActa on a 404 throws the same refusal type the write methods throw")
    void getActaNotFoundThrowsTheSharedRefusalType() {
        FidezClient client = clientAnswering(404,
                "{\"code\":\"ACTA_NOT_FOUND\",\"message\":\"no such acta\"}", "application/json");
        FidezClient.FidezRefusedException refused = assertThrows(FidezClient.FidezRefusedException.class,
                () -> client.getActa("acta-does-not-exist"));
        assertEquals(404, refused.httpStatus());
        assertTrue(refused.getMessage().contains("acta-does-not-exist"), refused.getMessage());
    }

    @Test
    @DisplayName("getActa on a 503 is not a bare IllegalStateException and keeps status and body")
    void getActaServerErrorIsNotABareIllegalState() {
        FidezClient client = clientAnswering(503, "upstream down", "text/plain");
        FidezClient.FidezOutcomeUnknownException thrown = assertThrows(
                FidezClient.FidezOutcomeUnknownException.class, () -> client.getActa("acta-1"));
        assertEquals(503, thrown.httpStatus());
        assertEquals("upstream down", thrown.responseBody());
        assertFalse(IllegalStateException.class.isInstance(thrown),
                "a caller should not have to know WHICH method it called to know what to catch, and "
                        + "IllegalStateException is what the other two methods do not throw: " + thrown);
        assertTrue(String.valueOf(thrown.getMessage()).contains("503"), thrown.getMessage());
        assertTrue(String.valueOf(thrown.getMessage()).contains("upstream down"), thrown.getMessage());
    }

    // ---------------------------------------------------------------- A3: a PEM that is not a PEM

    @Test
    @DisplayName("a public-key endpoint that answers JSON is rejected, not returned as a key")
    void aNonPemPublicKeyIsRejected() {
        FidezClient client = clientAnswering(200, "{\"ok\":true}", "application/json");
        FidezClient.FidezUnusableResponseException thrown =
                assertThrows(FidezClient.FidezUnusableResponseException.class, client::notaryPublicKeyPem);
        assertEquals("{\"ok\":true}", thrown.responseBody());
        assertTrue(String.valueOf(thrown.getMessage()).contains("/api/notary/public-key"),
                "the failure has to name the endpoint that did not answer with a key: " + thrown.getMessage());
        assertTrue(String.valueOf(thrown.getMessage()).contains("ok"),
                "what came back instead has to be in the message: " + thrown.getMessage());
    }

    @Test
    @DisplayName("one catch block covers every HTTP failure, whichever method was called")
    void oneCatchBlockCoversEveryMethod() {
        FidezClient refusing = clientAnswering(400, "{\"code\":\"NOPE\",\"message\":\"no\"}", "application/json");
        FidezClient.FidezCallFailure fromWrite = assertThrows(FidezClient.FidezCallFailure.class,
                () -> refusing.submitAction(validAction("ref-catch")));
        FidezClient.FidezCallFailure fromRead = assertThrows(FidezClient.FidezCallFailure.class,
                () -> refusing.getActa("acta-1"));
        FidezClient.FidezCallFailure fromMandate = assertThrows(FidezClient.FidezCallFailure.class,
                () -> refusing.registerMandate(validMandateRequest()));
        for (FidezClient.FidezCallFailure failure : new FidezClient.FidezCallFailure[] {
                fromWrite, fromRead, fromMandate}) {
            assertEquals(400, failure.httpStatus());
            assertTrue(failure.responseBody().contains("NOPE"), failure.responseBody());
        }
    }

    @Test
    @DisplayName("an unknown outcome with NO clientActionRef says so, because nothing can be asked later")
    void unknownWithoutAnIdempotencyKeySaysThereIsNothingToAskAbout() {
        FidezClient client = clientAnswering(500, "gateway exploded", "text/plain");
        ObjectNode noRef = validAction("unused");
        noRef.remove("clientActionRef");
        FidezClient.FidezOutcomeUnknownException thrown =
                assertThrows(FidezClient.FidezOutcomeUnknownException.class, () -> client.submitAction(noRef));
        assertEquals(null, thrown.clientActionRef());
        assertTrue(thrown.getMessage().contains("NO clientActionRef"), thrown.getMessage());
        assertFalse(thrown.getMessage().contains("nothing was posted to the ledger"), thrown.getMessage());
    }

    @Test
    @DisplayName("a real PEM is returned untouched")
    void aRealPemIsReturnedUntouched() {
        String pem = "-----BEGIN AGENT NOTARY PUBLIC KEY-----\nQUJD\n-----END AGENT NOTARY PUBLIC KEY-----\n";
        FidezClient client = clientAnswering(200, pem, "text/plain");
        assertEquals(pem, client.notaryPublicKeyPem());
    }
}
