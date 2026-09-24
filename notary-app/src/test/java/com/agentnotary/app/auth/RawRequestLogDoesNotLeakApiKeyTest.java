package com.agentnotary.app.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import com.agentnotary.app.keys.NotaryKeyManager;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Round 2 of 2026-09-24, gate AMEND-84 finding 2g / action A1: at root DEBUG/TRACE Tomcat's raw-request dump
 * ({@code org.apache.coyote.http11.Http11InputBuffer}) printed {@code Authorization: Bearer <key>}.
 *
 * <p>Runs the REAL deployment wiring in a CHILD JVM: key from the environment variable {@code FIDEZ_API_KEYS}
 * (the synthetic test key source is switched off), the packaged {@code application.yml}, root level TRACE
 * from the command line. One keyed write and one keyed read, then the WHOLE captured log is counted as bytes
 * (not line by line). Positive control: the principal id, which the TRACE-level request/response logging
 * prints, must appear - otherwise TRACE was not really on and a zero key count would prove nothing.
 * The key is synthetic, generated in memory, and never printed: a failure names only the offending loggers.
 */
class RawRequestLogDoesNotLeakApiKeyTest {

    private static final String PRINCIPAL = "log-probe-principal";

    @TempDir
    Path work;

    @Test
    void aKeyedRequestAtRootTraceNeverPutsTheKeyInTheLog() throws Exception {
        String key = SyntheticTestApiKeys.freshKey();
        int port;
        try (ServerSocket s = new ServerSocket(0, 0, InetAddress.getLoopbackAddress())) {
            port = s.getLocalPort();
        }
        String classpath = System.getProperty("surefire.test.class.path", System.getProperty("java.class.path"));
        String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        Path log = work.resolve("child-notary.log");
        Path notaryKeyDir = Files.createDirectories(work.resolve("notary-key"));

        ProcessBuilder pb = new ProcessBuilder(java, "-cp", classpath, "com.agentnotary.app.NotaryApplication",
                "--server.port=" + port, "--logging.level.root=TRACE",
                "--agent-notary.test.synthetic-api-keys=false");
        pb.environment().put(ApiKeyConfig.KEYS_ENV, PRINCIPAL + "=" + key);
        pb.environment().remove(ApiKeyConfig.KEYS_FILE_ENV);
        pb.environment().put(NotaryKeyManager.ENV_VAR, notaryKeyDir.toString());
        pb.redirectErrorStream(true);
        pb.redirectOutput(log.toFile());
        Process child = pb.start();
        try {
            HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
            String base = "http://127.0.0.1:" + port;
            waitUntilUp(http, base, child);
            HttpResponse<String> posted = http.send(HttpRequest.newBuilder(URI.create(base + "/api/mandates"))
                    .header("Content-Type", "application/json")
                    .header("Authorization", "Bearer " + key)
                    .POST(HttpRequest.BodyPublishers.ofString(mandate())).build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(201, posted.statusCode(), "the keyed write must succeed in the child JVM");
            HttpResponse<String> read = http.send(HttpRequest.newBuilder(URI.create(base + "/api/actas"))
                    .header("Authorization", "Bearer " + key).GET().build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, read.statusCode(), "the keyed read must succeed in the child JVM");
        } finally {
            child.descendants().forEach(ProcessHandle::destroyForcibly);
            child.destroy();
            if (!child.waitFor(30, TimeUnit.SECONDS)) {
                child.destroyForcibly();
                child.waitFor(30, TimeUnit.SECONDS);
            }
        }

        byte[] bytes = Files.readAllBytes(log);
        deleteWhenReleased(log);
        int principalHits = count(bytes, PRINCIPAL.getBytes(StandardCharsets.US_ASCII));
        int keyHits = count(bytes, key.getBytes(StandardCharsets.US_ASCII));
        assertTrue(principalHits >= 1, "positive control failed: the principal id is absent from a " + bytes.length
                + "-byte TRACE log, so this run cannot prove the key is absent");
        assertEquals(0, keyHits, "the API key reached the log " + keyHits + " time(s); loggers on those lines: "
                + loggersOnLinesContaining(new String(bytes, StandardCharsets.UTF_8), key));
    }

    private static void waitUntilUp(HttpClient http, String base, Process child) throws Exception {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(180);
        while (System.nanoTime() < deadline) {
            if (!child.isAlive()) {
                fail("the child notary exited with code " + child.exitValue() + " before it came up");
            }
            try {
                HttpResponse<Void> r = http.send(HttpRequest.newBuilder(URI.create(base + "/api/notary/public-key"))
                        .timeout(Duration.ofSeconds(5)).GET().build(), HttpResponse.BodyHandlers.discarding());
                if (r.statusCode() == 200) {
                    return;
                }
            } catch (java.io.IOException notYet) {
                // not listening yet
            }
            Thread.sleep(500);
        }
        fail("the child notary did not come up within 180 s");
    }

    /** Windows may hold the just-closed log for a moment after the child exits; retry, then let JUnit report. */
    private static void deleteWhenReleased(Path file) throws InterruptedException {
        for (int attempt = 0; attempt < 50; attempt++) {
            try {
                Files.deleteIfExists(file);
                return;
            } catch (java.io.IOException stillLocked) {
                Thread.sleep(200);
            }
        }
    }

    private static String mandate() {
        return "{\"principalId\":\"" + PRINCIPAL + "\",\"agentId\":\"agent-log-probe\","
                + "\"validFrom\":\"2026-01-01T00:00:00Z\",\"validUntil\":\"2027-01-01T00:00:00Z\","
                + "\"perTransactionMaxMinor\":1000000,\"perDayMaxMinor\":10000000,"
                + "\"allowedCurrencies\":[\"USD\"],\"counterpartyAllowList\":[],\"counterpartyDenyList\":[],"
                + "\"approvalRequiredThresholdMinor\":null,\"openingBalanceMinor\":100000000}";
    }

    static int count(byte[] haystack, byte[] needle) {
        int hits = 0;
        outer:
        for (int i = 0; i + needle.length <= haystack.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            hits++;
        }
        return hits;
    }

    /** Logger names only (the text between the thread bracket and " : "), never the line itself. */
    private static Set<String> loggersOnLinesContaining(String logText, String secret) {
        Set<String> loggers = new TreeSet<>();
        for (String line : logText.split("\\R")) {
            if (line.contains(secret)) {
                int colon = line.indexOf(" : ");
                int bracket = colon > 0 ? line.lastIndexOf("] ", colon) : -1;
                loggers.add(bracket >= 0 ? line.substring(bracket + 2, colon).trim() : "(continuation line)");
            }
        }
        return loggers;
    }
}
