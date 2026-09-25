package com.agentnotary.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.sdk.FidezClient.FidezCallFailure;
import com.agentnotary.sdk.FidezClient.FidezTransportFailureException;
import com.agentnotary.sdk.FidezClient.TransportFailureReason;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.net.URI;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpConnectTimeoutException;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

/**
 * What the client throws when a call gets NO HTTP answer at all - driven against raw local sockets
 * that refuse, never answer, or break the answer halfway.
 *
 * <p><b>Why this class exists (finding of 2026-09-25, Q17 analysis).</b> A network failure used to
 * leave {@code FidezClient} as a bare {@code UncheckedIOException}. The contract tells a caller to catch
 * {@link FidezCallFailure} to decide what to do when Fidez does not answer; a caller that did exactly
 * that would not catch a timeout, and a pilot that put the call inside a payment path would have seen
 * the payment aborted by an exception nobody handled - a payment stopped that nobody chose to stop.
 * The refused, never-answering and truncated cases were RED against the pre-fix code (3a4e840) with
 * "expected FidezCallFailure but was UncheckedIOException"; the normal answer must stay exception-free
 * on both sides.
 */
class FidezClientTransportFailureTest {

    /** Short enough that a notary that never answers costs half a second, not the 30 s default. */
    private static final Duration SHORT_REQUEST_TIMEOUT = Duration.ofMillis(500);

    private final List<AutoCloseable> toClose = new CopyOnWriteArrayList<>();

    @AfterEach
    void closeStubs() throws Exception {
        for (AutoCloseable c : toClose) {
            c.close();
        }
    }

    private static String syntheticKey() {
        return "synthetic-" + UUID.randomUUID() + "-" + UUID.randomUUID();
    }

    private static FidezClient client(URI base) {
        return new FidezClient(base, HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build(),
                syntheticKey(), SHORT_REQUEST_TIMEOUT);
    }

    /** A port that was just bound and released: nothing listens there, so a connect is refused. */
    private static URI refusingUri() throws IOException {
        try (ServerSocket s = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            return URI.create("http://127.0.0.1:" + s.getLocalPort());
        }
    }

    /**
     * A raw socket stand-in for the notary. It accepts, reads the request, then either writes
     * {@code rawResponseOrNull} verbatim and closes, or - when it is null - holds the connection open and
     * never answers.
     */
    private URI stub(String rawResponseOrNull) throws IOException {
        ServerSocket server = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        toClose.add(server);
        Thread acceptor = new Thread(() -> {
            while (!server.isClosed()) {
                try {
                    Socket socket = server.accept();
                    toClose.add(socket);
                    InputStream in = socket.getInputStream();
                    in.read(new byte[8192]);
                    if (rawResponseOrNull != null) {
                        OutputStream out = socket.getOutputStream();
                        out.write(rawResponseOrNull.getBytes(StandardCharsets.US_ASCII));
                        out.flush();
                        socket.close();
                    }
                } catch (IOException e) {
                    return;
                }
            }
        }, "transport-failure-stub");
        acceptor.setDaemon(true);
        acceptor.start();
        return URI.create("http://127.0.0.1:" + server.getLocalPort());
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

    /**
     * The contract, exactly as a caller would write it: catch {@link FidezCallFailure}. Anything else
     * escaping here is the defect this class guards against.
     */
    private static FidezTransportFailureException caughtByTheDocumentedCatch(Executable call) {
        FidezCallFailure failure = assertThrows(FidezCallFailure.class, call,
                "a call with no HTTP answer must be catchable as FidezCallFailure, the documented catch");
        return assertInstanceOf(FidezTransportFailureException.class, failure,
                "no HTTP answer must be the transport subtype, not an HTTP-status failure: " + failure);
    }

    private static void assertNoHttpAnswerFields(FidezTransportFailureException f, TransportFailureReason reason) {
        assertEquals(reason, f.reason(), "machine-readable reason: " + f.getMessage());
        assertEquals(FidezTransportFailureException.NO_HTTP_STATUS, f.httpStatus());
        assertEquals("TRANSPORT_" + reason.name(), f.code());
        assertNull(f.responseBody(), "there was no answer, so there is no body");
        assertInstanceOf(IOException.class, f.getCause(), "the original transport exception must be attached");
    }

    // ------------------------------------------------------------------ TIMEOUT

    @Test
    @DisplayName("a write to a notary that never answers is a FidezCallFailure, reason TIMEOUT, outcome UNKNOWN")
    void writeToANotaryThatNeverAnswersIsATimeout() throws IOException {
        FidezClient client = client(stub(null));
        FidezTransportFailureException f =
                caughtByTheDocumentedCatch(() -> client.submitAction(validAction("ref-timeout")));
        assertNoHttpAnswerFields(f, TransportFailureReason.TIMEOUT);
        assertInstanceOf(HttpTimeoutException.class, f.getCause());
        String message = f.getMessage();
        assertTrue(message.contains("POST /api/actions"), message);
        assertTrue(message.contains("UNKNOWN"),
                "after a timeout on a write the notary may have acted - the message must say UNKNOWN: " + message);
        assertFalse(message.contains("No connection was established"),
                "a timeout after the request went out must not claim nothing reached the notary: " + message);
    }

    @Test
    @DisplayName("a read from a notary that never answers is a FidezCallFailure, reason TIMEOUT")
    void readFromANotaryThatNeverAnswersIsATimeout() throws IOException {
        FidezClient client = client(stub(null));
        FidezTransportFailureException f = caughtByTheDocumentedCatch(client::notaryPublicKeyPem);
        assertNoHttpAnswerFields(f, TransportFailureReason.TIMEOUT);
    }

    // ------------------------------------------------------------------ UNREACHABLE

    @Test
    @DisplayName("a write to a port that refuses connections is a FidezCallFailure, reason UNREACHABLE")
    void writeToARefusedPortIsUnreachable() throws IOException {
        FidezClient client = client(refusingUri());
        FidezTransportFailureException f =
                caughtByTheDocumentedCatch(() -> client.submitAction(validAction("ref-refused")));
        assertNoHttpAnswerFields(f, TransportFailureReason.UNREACHABLE);
        assertInstanceOf(ConnectException.class, f.getCause());
        assertTrue(f.getMessage().contains("No connection was established"), f.getMessage());
    }

    @Test
    @DisplayName("a read from a port that refuses connections is a FidezCallFailure, reason UNREACHABLE")
    void readFromARefusedPortIsUnreachable() throws IOException {
        FidezClient client = client(refusingUri());
        FidezTransportFailureException f = caughtByTheDocumentedCatch(client::notaryPublicKeyPem);
        assertNoHttpAnswerFields(f, TransportFailureReason.UNREACHABLE);
    }

    // ------------------------------------------------------------------ IO

    @Test
    @DisplayName("an answer that breaks off before its announced length is a FidezCallFailure, reason IO")
    void truncatedAnswerIsIo() throws IOException {
        FidezClient client = client(stub("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                + "Content-Length: 1000\r\n\r\n-----BEGIN"));
        FidezTransportFailureException f = caughtByTheDocumentedCatch(client::notaryPublicKeyPem);
        assertNoHttpAnswerFields(f, TransportFailureReason.IO);
        assertTrue(f.getMessage().contains("UNKNOWN"), f.getMessage());
    }

    // ------------------------------------------------------------------ the other outcome

    @Test
    @DisplayName("a normal answer throws nothing - the same stub machinery, answering in full")
    void normalAnswerThrowsNothing() throws IOException {
        String pem = "-----BEGIN PUBLIC KEY-----\nstub\n-----END PUBLIC KEY-----\n";
        FidezClient client = client(stub("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                + "Content-Length: " + pem.length() + "\r\nConnection: close\r\n\r\n" + pem));
        assertEquals(pem, client.notaryPublicKeyPem());
    }

    @Test
    @DisplayName("isUp() still answers false, not an exception, when the notary is unreachable")
    void isUpStaysFalseOnTransportFailure() throws IOException {
        assertFalse(client(refusingUri()).isUp());
    }

    // ------------------------------------------------------------------ classification

    @Test
    @DisplayName("classification: connect timeout is TIMEOUT, unknown host is UNREACHABLE, anything else is IO")
    void classificationOfTransportExceptions() {
        assertEquals(TransportFailureReason.TIMEOUT, FidezClient.classify(new HttpConnectTimeoutException("connect")));
        assertEquals(TransportFailureReason.TIMEOUT, FidezClient.classify(new HttpTimeoutException("request")));
        assertEquals(TransportFailureReason.UNREACHABLE, FidezClient.classify(new ConnectException("refused")));
        assertEquals(TransportFailureReason.UNREACHABLE, FidezClient.classify(new UnknownHostException("nohost")));
        assertEquals(TransportFailureReason.IO, FidezClient.classify(new SocketException("Connection reset")));
        assertEquals(TransportFailureReason.IO, FidezClient.classify(new IOException("anything else")));
    }
}
