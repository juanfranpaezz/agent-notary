package com.agentnotary.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.sdk.FidezClient.FidezCallFailure;
import com.agentnotary.sdk.FidezClient.FidezUnusableResponseException;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

/**
 * A success status whose body cannot be read as JSON at all - driven against a raw local socket that
 * writes a complete HTTP answer and closes.
 *
 * <p><b>Why this class exists (gate A1 of 2026-09-25).</b> A body sent with no Content-Length ends when
 * the connection closes, so a JSON document cut short by a proxy or a crash arrives as a COMPLETE,
 * successful HTTP answer. So does a proxy's HTML error page served with a 200. Both used to escape
 * {@code FidezClient} as a bare {@code UncheckedIOException} thrown by {@code FidezSchemas.parse} -
 * outside the {@link FidezCallFailure} family the contract tells a caller to catch - and on
 * {@code submitAction} that happens AFTER a 201, when the acta WAS written. Every case here except the
 * two "other outcome" cases was RED against d082fdd.
 */
class FidezClientUnparseableSuccessBodyTest {

    private final List<AutoCloseable> toClose = new CopyOnWriteArrayList<>();

    @AfterEach
    void closeStubs() throws Exception {
        for (AutoCloseable c : toClose) {
            c.close();
        }
    }

    private static FidezClient client(URI base) {
        return new FidezClient(base, HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build(),
                "synthetic-" + UUID.randomUUID() + "-" + UUID.randomUUID(), Duration.ofSeconds(5));
    }

    /** Accepts, reads the request, writes {@code rawResponse} verbatim and closes; counts connections. */
    private URI answering(String rawResponse, AtomicInteger connections) throws IOException {
        ServerSocket server = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        toClose.add(server);
        Thread acceptor = new Thread(() -> {
            while (!server.isClosed()) {
                try (Socket socket = server.accept()) {
                    connections.incrementAndGet();
                    InputStream in = socket.getInputStream();
                    StubHttpRequestReader.readWholeRequest(in);
                    OutputStream out = socket.getOutputStream();
                    out.write(rawResponse.getBytes(StandardCharsets.UTF_8));
                    out.flush();
                } catch (IOException e) {
                    return;
                }
            }
        }, "unparseable-success-body-stub");
        acceptor.setDaemon(true);
        acceptor.start();
        return URI.create("http://127.0.0.1:" + server.getLocalPort());
    }

    private URI answering(String rawResponse) throws IOException {
        return answering(rawResponse, new AtomicInteger());
    }

    /** A body with NO Content-Length: the close ends it, so a cut-short document is a complete answer. */
    private static String closeDelimited(String statusLine, String contentType, String body) {
        return statusLine + "\r\nContent-Type: " + contentType + "\r\nConnection: close\r\n\r\n" + body;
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

    /** The contract exactly as a caller writes it: catch {@link FidezCallFailure}. */
    private static FidezUnusableResponseException caughtByTheDocumentedCatch(Executable call) {
        FidezCallFailure failure = assertThrows(FidezCallFailure.class, call,
                "a success status with an unparseable body must be catchable as FidezCallFailure");
        return assertInstanceOf(FidezUnusableResponseException.class, failure,
                "a success status with an unusable body must be the unusable-response subtype: " + failure);
    }

    private static void assertCarriesStatusRawBodyAndCode(FidezUnusableResponseException f, int status, String body) {
        assertEquals(status, f.httpStatus(), "the success status that came back");
        assertEquals(body, f.responseBody(), "the body exactly as it came off the wire");
        assertEquals("UNUSABLE_RESPONSE", f.code());
    }

    // ------------------------------------------------------------------ the fixed cases

    @Test
    @DisplayName("V07: truncated JSON on a 201 from submitAction is FidezUnusableResponse and says the write LANDED")
    void truncatedActaOnA201IsUnusableAndSaysTheWriteLanded() throws IOException {
        String cut = "{\"actaId\":\"acta-stub-1\",\"chainSeq\":4,\"verdicts\":[{\"rule\":\"PER_TX";
        FidezClient client = client(answering(closeDelimited("HTTP/1.1 201 Created", "application/json", cut)));
        FidezUnusableResponseException f =
                caughtByTheDocumentedCatch(() -> client.submitAction(validAction("ref-truncated-201")));
        assertCarriesStatusRawBodyAndCode(f, 201, cut);
        assertNotNull(f.getCause(), "the parse failure must be attached as the cause");
        String message = f.getMessage();
        assertTrue(message.contains("POST /api/actions") && message.contains("201"), message);
        assertTrue(message.contains("WAS written"), "after a 201 the acta exists - the message must say so: " + message);
        assertTrue(message.contains("ref-truncated-201"), "the ref that resolves it must be in the message: " + message);
    }

    @Test
    @DisplayName("truncated JSON on a 201 from registerMandate is FidezUnusableResponse and says it was registered")
    void truncatedMandateOnA201IsUnusable() throws IOException {
        String cut = "{\"mandateId\":\"mandate-stub-9\",\"vers";
        FidezClient client = client(answering(closeDelimited("HTTP/1.1 201 Created", "application/json", cut)));
        FidezUnusableResponseException f =
                caughtByTheDocumentedCatch(() -> client.registerMandate(validMandateRequest()));
        assertCarriesStatusRawBodyAndCode(f, 201, cut);
        assertNotNull(f.getCause());
        assertTrue(f.getMessage().contains("WAS registered"), f.getMessage());
    }

    @Test
    @DisplayName("V08: an HTML page on a 200 from getActa is FidezUnusableResponse, and nothing was written")
    void htmlOnA200FromGetActaIsUnusable() throws IOException {
        String html = "<html><body><h1>502 Bad Gateway</h1>proxy says hello</body></html>";
        FidezClient client = client(answering(closeDelimited("HTTP/1.1 200 OK", "text/html", html)));
        FidezUnusableResponseException f = caughtByTheDocumentedCatch(() -> client.getActa("acta-stub-1"));
        assertCarriesStatusRawBodyAndCode(f, 200, html);
        assertNotNull(f.getCause());
        assertTrue(f.getMessage().contains("wrote nothing"), f.getMessage());
    }

    @Test
    @DisplayName("an EMPTY body on a 201 from submitAction is FidezUnusableResponse - there is no document to read")
    void emptyBodyOnA201IsUnusable() throws IOException {
        FidezClient client = client(answering(
                "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
        FidezUnusableResponseException f =
                caughtByTheDocumentedCatch(() -> client.submitAction(validAction("ref-empty-201")));
        assertCarriesStatusRawBodyAndCode(f, 201, "");
    }

    // ------------------------------------------------------------------ the other outcome

    @Test
    @DisplayName("a body that PARSES but has the wrong shape stays a FidezSchemaViolation, outside the family (README)")
    void parseableWrongShapeStaysASchemaViolation() throws IOException {
        String wrongShape = "{\"actaId\":\"acta-stub-1\"}";
        FidezClient client = client(answering(closeDelimited("HTTP/1.1 201 Created", "application/json", wrongShape)));
        RuntimeException thrown = assertThrows(RuntimeException.class,
                () -> client.submitAction(validAction("ref-wrong-shape")));
        assertInstanceOf(FidezSchemas.FidezSchemaViolation.class, thrown,
                "the wrapper must catch only an UNPARSEABLE body, never a contract violation: " + thrown);
        assertFalse(thrown instanceof FidezCallFailure, "documented as outside the family");
    }

    @Test
    @DisplayName("an actaId that cannot form a request URI is an IllegalArgumentException and nothing is sent (README)")
    void actaIdThatCannotFormAUriIsNotSent() throws IOException {
        AtomicInteger connections = new AtomicInteger();
        FidezClient client = client(answering(closeDelimited("HTTP/1.1 200 OK", "application/json", "{}"), connections));
        assertThrows(IllegalArgumentException.class, () -> client.getActa("acta with spaces"));
        assertEquals(0, connections.get(), "a request that cannot be formed must never reach the wire");
    }
}
