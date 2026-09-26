package com.agentnotary.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.sdk.FidezClient.FidezCallFailure;
import com.agentnotary.sdk.FidezClient.FidezTransportFailureException;
import com.agentnotary.sdk.FidezClient.TransportFailureReason;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

/**
 * The request timeout bounds the WHOLE exchange, the body included - driven against a raw local socket
 * that sends the status line and headers, then part of the body, then goes silent with the connection
 * held open.
 *
 * <p><b>Why this class exists (gate A2 of 2026-09-25).</b> The JDK request timeout stops counting once the
 * response HEADERS arrive, so a body that stalled after them used to hang the call with no exception
 * at all: with the public constructor (30 s documented) the verifier measured a call still blocked at
 * 45 s. The three stall cases were RED against d082fdd (the preemptive guard fired); the split-body
 * case is the other outcome - a body that pauses but completes inside the deadline must still succeed.
 */
class FidezClientStalledBodyDeadlineTest {

    private static final Duration REQUEST_TIMEOUT = Duration.ofMillis(700);

    /** Far above the 700 ms deadline, far below a hang: a call still blocked here is the defect. */
    private static final Duration GUARD = Duration.ofSeconds(5);

    private final List<AutoCloseable> toClose = new CopyOnWriteArrayList<>();

    /** Counted down when the CLIENT closes a stalled connection: the deadline must abort the exchange,
     *  not merely stop waiting for it and leave the socket open behind the caller. */
    private final CountDownLatch clientClosedTheStalledConnection = new CountDownLatch(1);

    @AfterEach
    void closeStubs() throws Exception {
        for (AutoCloseable c : toClose) {
            c.close();
        }
    }

    private static FidezClient client(URI base) {
        return new FidezClient(base, HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build(),
                "synthetic-" + UUID.randomUUID() + "-" + UUID.randomUUID(), REQUEST_TIMEOUT);
    }

    /**
     * Accepts, reads the request, writes {@code head}, waits {@code pauseMillis}, then writes {@code tail}
     * and closes - or, when {@code tail} is null, holds the connection open without another byte until
     * the test closes it.
     */
    private URI stub(String head, long pauseMillis, String tailOrNull) throws IOException {
        ServerSocket server = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        toClose.add(server);
        Thread acceptor = new Thread(() -> {
            while (!server.isClosed()) {
                try {
                    Socket socket = server.accept();
                    toClose.add(socket);
                    InputStream in = socket.getInputStream();
                    StubHttpRequestReader.readWholeRequest(in);
                    OutputStream out = socket.getOutputStream();
                    out.write(head.getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                    if (tailOrNull != null) {
                        Thread.sleep(pauseMillis);
                        out.write(tailOrNull.getBytes(StandardCharsets.US_ASCII));
                        out.flush();
                        socket.close();
                    } else {
                        while (in.read() != -1) {
                            // drain until the client closes its end
                        }
                        clientClosedTheStalledConnection.countDown();
                    }
                } catch (IOException | InterruptedException e) {
                    return;
                }
            }
        }, "stalled-body-stub");
        acceptor.setDaemon(true);
        acceptor.start();
        return URI.create("http://127.0.0.1:" + server.getLocalPort());
    }

    private static String headThenHalfABody(String statusLine, String contentType, String halfBody) {
        return statusLine + "\r\nContent-Type: " + contentType + "\r\nContent-Length: 500\r\n\r\n" + halfBody;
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

    /** Catch it the documented way, inside the guard; return it with the elapsed time. */
    private static FidezTransportFailureException timedOutInsideTheGuard(Executable call) {
        FidezCallFailure failure = assertTimeoutPreemptively(GUARD, () -> assertThrows(FidezCallFailure.class, call,
                "a stalled body must end as a FidezCallFailure, not hang"));
        FidezTransportFailureException f = assertInstanceOf(FidezTransportFailureException.class, failure,
                "a stalled body is no complete HTTP answer: transport subtype expected, got " + failure);
        assertEquals(TransportFailureReason.TIMEOUT, f.reason(), f.getMessage());
        assertEquals(FidezTransportFailureException.NO_HTTP_STATUS, f.httpStatus());
        assertEquals("TRANSPORT_TIMEOUT", f.code());
        assertNull(f.responseBody());
        assertInstanceOf(HttpTimeoutException.class, f.getCause(), "the cause is a timeout: " + f.getCause());
        return f;
    }

    @Test
    @DisplayName("V05: getActa whose body stalls after the headers is TIMEOUT inside the deadline, not a hang")
    void getActaWithAStalledBodyTimesOut() throws IOException, InterruptedException {
        FidezClient client = client(stub(headThenHalfABody("HTTP/1.1 200 OK", "application/json",
                "{\"actaId\":\"acta-stub-1\","), 0, null));
        long start = System.nanoTime();
        timedOutInsideTheGuard(() -> client.getActa("acta-stub-1"));
        long elapsedMillis = (System.nanoTime() - start) / 1_000_000;
        assertTrue(elapsedMillis < 3_000, "the deadline is 700 ms; it took " + elapsedMillis + " ms");
        assertTrue(clientClosedTheStalledConnection.await(3, TimeUnit.SECONDS),
                "the timed-out exchange must be aborted - the client closes the stalled connection");
    }

    @Test
    @DisplayName("submitAction whose 201 body stalls is TIMEOUT and says the outcome is UNKNOWN")
    void submitActionWithAStalledBodyTimesOutAsUnknown() throws IOException {
        FidezClient client = client(stub(headThenHalfABody("HTTP/1.1 201 Created", "application/json",
                "{\"actaId\":\"acta-stub-1\","), 0, null));
        FidezTransportFailureException f = timedOutInsideTheGuard(
                () -> client.submitAction(validAction("ref-stalled-201")));
        assertTrue(f.getMessage().contains("UNKNOWN"), f.getMessage());
        assertTrue(f.getMessage().contains("POST /api/actions"), f.getMessage());
    }

    @Test
    @DisplayName("notaryPublicKeyPem whose body stalls is TIMEOUT too - every call method shares the deadline")
    void publicKeyWithAStalledBodyTimesOut() throws IOException {
        FidezClient client = client(stub(headThenHalfABody("HTTP/1.1 200 OK", "text/plain",
                "-----BEGIN PUBLIC KEY-----\n"), 0, null));
        timedOutInsideTheGuard(client::notaryPublicKeyPem);
    }

    @Test
    @DisplayName("an interrupted caller gets IllegalStateException, OUTSIDE the family, interrupt flag kept (README)")
    void interruptedCallerGetsIllegalStateOutsideTheFamily() throws IOException {
        FidezClient client = client(stub(headThenHalfABody("HTTP/1.1 200 OK", "text/plain",
                "-----BEGIN PUBLIC KEY-----\n"), 0, null));
        Thread.currentThread().interrupt();
        try {
            RuntimeException thrown = assertThrows(RuntimeException.class, client::notaryPublicKeyPem);
            assertInstanceOf(IllegalStateException.class, thrown, "documented: interrupt is not a call failure");
            assertFalse(thrown instanceof FidezCallFailure, "documented as outside the family");
            assertTrue(Thread.currentThread().isInterrupted(), "the caller's interrupt must be preserved");
        } finally {
            Thread.interrupted();
        }
    }

    // ------------------------------------------------------------------ the other outcome

    @Test
    @DisplayName("a body that pauses 200 ms but completes inside the deadline still succeeds")
    void aBodyThatPausesButCompletesInTimeSucceeds() throws IOException {
        String first = "-----BEGIN PUBLIC KEY-----\n";
        String second = "stub\n-----END PUBLIC KEY-----\n";
        String head = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "
                + (first.length() + second.length()) + "\r\nConnection: close\r\n\r\n" + first;
        FidezClient client = client(stub(head, 200, second));
        String pem = assertTimeoutPreemptively(GUARD, client::notaryPublicKeyPem);
        assertEquals(first + second, pem);
    }
}
