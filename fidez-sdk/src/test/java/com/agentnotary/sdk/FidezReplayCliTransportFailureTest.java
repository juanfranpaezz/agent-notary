package com.agentnotary.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * {@link FidezReplayCli} when an action line gets NO HTTP answer - driven against a raw local socket
 * notary that serves the public key and then drops or refuses the action calls.
 *
 * <p><b>Why this class exists (gate A5 of 2026-09-25).</b> The replay caught only a refusal and an
 * unknown status. A transport failure escaped {@code run(...)} and aborted the whole replay: every later
 * line unsent, and the line that failed never reported as the unknown it is. Both cases here were RED with
 * the transport catch removed (the exception escaped the run).
 */
class FidezReplayCliTransportFailureTest {

    private static final String PEM = "-----BEGIN PUBLIC KEY-----\nstub\n-----END PUBLIC KEY-----\n";

    private final List<AutoCloseable> toClose = new CopyOnWriteArrayList<>();

    @TempDir
    Path work;

    @AfterEach
    void closeStubs() throws Exception {
        for (AutoCloseable c : toClose) {
            c.close();
        }
    }

    /**
     * Serves the public key; then, per action request: closes without a byte when the body carries
     * {@code ref-no-answer}, otherwise answers a 400. With {@code goAwayAfterTheKey} the whole stub stops
     * listening once the key is served, so the next connect is refused.
     */
    private URI stubNotary(boolean goAwayAfterTheKey) throws IOException {
        ServerSocket server = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        toClose.add(server);
        Thread acceptor = new Thread(() -> {
            while (!server.isClosed()) {
                try (Socket socket = server.accept()) {
                    String request = StubHttpRequestReader.readWholeRequest(socket.getInputStream());
                    if (request == null) {
                        continue;
                    }
                    OutputStream out = socket.getOutputStream();
                    if (request.startsWith("GET /api/notary/public-key")) {
                        if (goAwayAfterTheKey) {
                            server.close();
                        }
                        out.write(("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: " + PEM.length()
                                + "\r\nConnection: close\r\n\r\n" + PEM).getBytes(StandardCharsets.US_ASCII));
                        out.flush();
                    } else if (request.contains("ref-no-answer")) {
                        // close without writing a byte: no HTTP answer at all
                    } else {
                        String refusal = "{\"code\":\"STUB_REFUSAL\",\"message\":\"refused by the stub\"}";
                        out.write(("HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: "
                                + refusal.length() + "\r\nConnection: close\r\n\r\n" + refusal)
                                .getBytes(StandardCharsets.US_ASCII));
                        out.flush();
                    }
                } catch (IOException e) {
                    return;
                }
            }
        }, "replay-cli-stub-notary");
        acceptor.setDaemon(true);
        acceptor.start();
        return URI.create("http://127.0.0.1:" + server.getLocalPort());
    }

    private static FidezClient client(URI base) {
        return new FidezClient(base, HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build(),
                "synthetic-" + UUID.randomUUID() + "-" + UUID.randomUUID(), Duration.ofSeconds(5));
    }

    private static String actionLine(String clientActionRef) {
        ObjectNode body = FidezClient.object();
        body.put("mandateId", "mandate-stub-1");
        body.put("mandateVersion", 1);
        body.put("actionType", "pay");
        body.put("counterpartyId", "vendor-stub");
        body.put("amountMinor", 4_000L);
        body.put("currency", "USD");
        body.put("clientActionRef", clientActionRef);
        ObjectNode line = FidezClient.object();
        line.put("kind", "action");
        line.set("body", body);
        return line.toString();
    }

    private record Replay(int exitCode, String stdout) {
    }

    /** Runs the replay with stdout captured; anything escaping the run fails the test by itself. */
    private Replay replay(URI base, String... lines) throws Exception {
        Path events = work.resolve("events.jsonl");
        Files.writeString(events, String.join("\n", lines) + "\n", StandardCharsets.UTF_8);
        PrintStream original = System.out;
        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        System.setOut(new PrintStream(captured, true, StandardCharsets.UTF_8));
        try {
            int exit = FidezReplayCli.run(client(base), events, work.resolve("out"), null);
            return new Replay(exit, captured.toString(StandardCharsets.UTF_8));
        } finally {
            System.setOut(original);
        }
    }

    @Test
    @DisplayName("an action line with no HTTP answer is an OUTCOME UNKNOWN line failure and the replay goes on")
    void noAnswerOnAnActionLineIsAnUnknownAndTheRunContinues() throws Exception {
        Replay r = replay(stubNotary(false), actionLine("ref-no-answer"), actionLine("ref-refused"));
        assertEquals(1, r.exitCode(), r.stdout());
        assertTrue(r.stdout().contains("line 1: NO HTTP ANSWER (IO) - OUTCOME UNKNOWN"), r.stdout());
        assertTrue(r.stdout().contains("line 2: REFUSED"), "the line AFTER the failure must still run: " + r.stdout());
        assertTrue(r.stdout().contains("replayed 2 action(s), wrote 0 acta(s), 1 line failure(s)"), r.stdout());
    }

    @Test
    @DisplayName("an action line whose notary went away is a line failure that says no connection was made")
    void unreachableNotaryOnAnActionLineSaysNotSent() throws Exception {
        Replay r = replay(stubNotary(true), actionLine("ref-after-go-away"));
        assertEquals(1, r.exitCode(), r.stdout());
        assertTrue(r.stdout().contains("line 1: NO HTTP ANSWER (UNREACHABLE) - no connection was established"),
                r.stdout());
        assertFalse(r.stdout().contains("OUTCOME UNKNOWN"),
                "UNREACHABLE is the one reason where the outcome IS known: " + r.stdout());
        assertTrue(r.stdout().contains("replayed 1 action(s), wrote 0 acta(s), 1 line failure(s)"), r.stdout());
    }
}
