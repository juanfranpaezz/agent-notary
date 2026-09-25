package com.agentnotary.app.auth;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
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
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Round 3 of 2026-09-24 (round-2 gate row 1b', action A4). The {@code application.yml} pin of the Tomcat raw-request
 * loggers was a documented LIMIT, not a fix: each of four single operator settings put the API key back in the log
 * 13-21 times (the coyote environment variable, a CHILD-logger system property, a logback config override, and
 * {@code spring.mvc.log-request-details=true}). The notary now REFUSES TO START under any of them.
 *
 * <p>Real deployment wiring, in a CHILD JVM: the packaged {@code application.yml}, the key from the environment
 * variable {@code FIDEZ_API_KEYS}, the setting applied the way an operator would apply it. Each unsafe setting must
 * make the child exit non-zero, never answer HTTP, and say why; the unmodified default must come up and serve.
 * RED at the round-2 tree: every unsafe child came up and served. The positive control for the pin itself (root
 * TRACE, pin intact, 0 key occurrences) is {@link RawRequestLogDoesNotLeakApiKeyTest}. Synthetic key, never printed.
 */
class UnsafeRequestLoggingRefusalTest {

    /** Kept as a literal on purpose: the test must compile and run against a tree without the guard. */
    private static final String REFUSAL = "REFUSING TO START";
    private static final String PRINCIPAL = "log-guard-principal";
    /** Where a child with the Tomcat access log on writes it; its files are counted for the key too. */
    private static final String ACCESS_LOG_DIR = "access-logs";

    @TempDir
    Path work;

    /** {@code authenticatedStatus}: status of the one authenticated GET sent when the child came up, else null. */
    private record Outcome(boolean cameUp, Integer exitCode, String output, int keyHits, Integer authenticatedStatus) {
    }

    @Test
    void theCoyoteEnvironmentVariableAtTraceRefusesToStart() throws Exception {
        assertRefused(run(List.of(), List.of(), Map.of("LOGGING_LEVEL_ORG_APACHE_COYOTE", "TRACE")),
                "org.apache.coyote");
    }

    @Test
    void aChildLoggerSystemPropertyAtTraceRefusesToStart() throws Exception {
        assertRefused(run(List.of("-Dlogging.level.org.apache.coyote.http11=TRACE"), List.of(), Map.of()),
                "org.apache.coyote.http11");
    }

    @Test
    void aLogbackConfigOverrideNamingAChildLoggerAtTraceRefusesToStart() throws Exception {
        Path config = work.resolve("operator-logback.xml");
        Files.writeString(config, """
                <configuration>
                  <appender name="CONSOLE" class="ch.qos.logback.core.ConsoleAppender">
                    <encoder><pattern>%d %-5level [%thread] %logger : %msg%n</pattern></encoder>
                  </appender>
                  <logger name="org.apache.coyote.http11" level="TRACE"/>
                  <root level="INFO"><appender-ref ref="CONSOLE"/></root>
                </configuration>
                """, StandardCharsets.UTF_8);
        assertRefused(run(List.of(), List.of("--logging.config=" + config), Map.of()), "org.apache.coyote.http11");
    }

    @Test
    void theRequestDetailsFlagRefusesToStart() throws Exception {
        assertRefused(run(List.of(), List.of("--spring.mvc.log-request-details=true", "--logging.level.root=TRACE"),
                Map.of()), "spring.mvc.log-request-details");
    }

    /** Round-3 gate A3: the Tomcat access log with a pattern echoing the Authorization header wrote the key to disk. */
    @Test
    void anAccessLogPatternEchoingTheAuthorizationHeaderRefusesToStart() throws Exception {
        assertRefused(run(List.of(), List.of("--server.tomcat.accesslog.enabled=true",
                "--server.tomcat.accesslog.pattern=%h %r %{Authorization}i",
                "--server.tomcat.accesslog.directory=" + work.resolve(ACCESS_LOG_DIR),
                "--server.tomcat.accesslog.buffered=false"), Map.of()), "server.tomcat.accesslog.pattern");
    }

    @Test
    void theDefaultSettingsStartAndServe() throws Exception {
        Outcome o = run(List.of(), List.of(), Map.of());
        assertTrue(o.cameUp(), "the notary with its packaged settings must come up; exit code " + o.exitCode());
        assertFalse(o.output().contains(REFUSAL), "the default settings must not trip the refusal");
        // Round-3 gate A6: the key check below is live only if an AUTHENTICATED request really went through.
        assertEquals(200, o.authenticatedStatus(), "the authenticated GET must have been served with the key");
        assertEquals(0, o.keyHits(), "the key must not reach the log");
    }

    // ---- Round 5 (2026-09-25, S60 A4): the does-not-fire twin of EACH refusal above, on the SAME setting with its safe
    // value, so the guard is shown to read the VALUE and not to trip on the mere presence of the setting.

    @Test
    void theCoyoteEnvironmentVariableAtInfoStarts() throws Exception {
        assertStarts(run(List.of(), List.of(), Map.of("LOGGING_LEVEL_ORG_APACHE_COYOTE", "INFO")),
                "LOGGING_LEVEL_ORG_APACHE_COYOTE=INFO");
    }

    @Test
    void aChildLoggerSystemPropertyAtInfoStarts() throws Exception {
        assertStarts(run(List.of("-Dlogging.level.org.apache.coyote.http11=INFO"), List.of(), Map.of()),
                "-Dlogging.level.org.apache.coyote.http11=INFO");
    }

    @Test
    void aLogbackConfigOverrideNamingAChildLoggerAtInfoStarts() throws Exception {
        Path config = work.resolve("operator-logback-info.xml");
        Files.writeString(config, """
                <configuration>
                  <appender name="CONSOLE" class="ch.qos.logback.core.ConsoleAppender">
                    <encoder><pattern>%d %-5level [%thread] %logger : %msg%n</pattern></encoder>
                  </appender>
                  <logger name="org.apache.coyote.http11" level="INFO"/>
                  <root level="INFO"><appender-ref ref="CONSOLE"/></root>
                </configuration>
                """, StandardCharsets.UTF_8);
        assertStarts(run(List.of(), List.of("--logging.config=" + config), Map.of()), "logging.config at INFO");
    }

    @Test
    void theRequestDetailsFlagSetToFalseStarts() throws Exception {
        assertStarts(run(List.of(), List.of("--spring.mvc.log-request-details=false"), Map.of()),
                "--spring.mvc.log-request-details=false");
    }

    /** Round 5 (S65b): the access log ON with Spring Boot's DEFAULT pattern ({@code common}, which contains {@code %r})
     *  refuses - until this round the notary started and wrote the query string, key included, to the file. */
    @Test
    void theAccessLogWithItsDefaultPatternRefusesToStart() throws Exception {
        assertRefused(run(List.of(), List.of("--server.tomcat.accesslog.enabled=true",
                "--server.tomcat.accesslog.directory=" + work.resolve(ACCESS_LOG_DIR),
                "--server.tomcat.accesslog.buffered=false"), Map.of()), "server.tomcat.accesslog.pattern");
    }

    /** ... and its twin: the access log ON with a pattern that prints the path WITHOUT its query string starts. */
    @Test
    void theAccessLogWithAPathOnlyPatternStarts() throws Exception {
        assertStarts(run(List.of(), List.of("--server.tomcat.accesslog.enabled=true",
                "--server.tomcat.accesslog.pattern=%h %l %u %t \"%m %U\" %s %b",
                "--server.tomcat.accesslog.directory=" + work.resolve(ACCESS_LOG_DIR),
                "--server.tomcat.accesslog.buffered=false"), Map.of()), "access log on, %m %U pattern");
    }

    private static void assertStarts(Outcome o, String setting) {
        assertTrue(o.cameUp(), "the notary must come up under " + setting + "; exit code " + o.exitCode());
        assertFalse(o.output().contains(REFUSAL), "the safe value " + setting + " must not trip the refusal");
        assertEquals(200, o.authenticatedStatus(), "the authenticated GET must have been served with the key");
        assertEquals(0, o.keyHits(), "the key must not reach the log under " + setting);
    }

    private static void assertRefused(Outcome o, String namedSetting) {
        // Both checked even when the child came up (round-3 gate A6): with the guard gone, the report shows the leak.
        assertAll(() -> assertFalse(o.cameUp(), "the notary came up and served HTTP under an unsafe logging setting ("
                        + namedSetting + "); it must refuse to start"),
                () -> assertEquals(0, o.keyHits(), "the key must not reach the log (authenticated GET status "
                        + o.authenticatedStatus() + ")"));
        assertNotNull(o.exitCode(), "the child neither came up nor exited");
        assertNotEquals(0, o.exitCode(), "a refusal must exit non-zero");
        assertTrue(o.output().contains(REFUSAL), "the child exited without the refusal message; output was "
                + o.output().length() + " chars");
        assertTrue(o.output().contains(namedSetting), "the refusal must name the offending setting " + namedSetting);
        assertEquals(0, o.keyHits(), "the key must not reach the log");
    }

    /** Starts the child, waits until it either answers HTTP (cameUp) or exits; never leaves the child running. */
    private Outcome run(List<String> jvmArgs, List<String> appArgs, Map<String, String> env) throws Exception {
        String key = SyntheticTestApiKeys.freshKey();
        int port;
        try (ServerSocket s = new ServerSocket(0, 0, InetAddress.getLoopbackAddress())) {
            port = s.getLocalPort();
        }
        String classpath = System.getProperty("surefire.test.class.path", System.getProperty("java.class.path"));
        String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        Path log = Files.createTempFile(work, "child-notary-", ".log");
        Path notaryKeyDir = Files.createTempDirectory(work, "notary-key-");

        List<String> cmd = new ArrayList<>();
        cmd.add(java);
        cmd.addAll(jvmArgs);
        cmd.addAll(List.of("-cp", classpath, "com.agentnotary.app.NotaryApplication", "--server.port=" + port,
                "--agent-notary.test.synthetic-api-keys=false"));
        cmd.addAll(appArgs);
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.environment().put(ApiKeyConfig.KEYS_ENV, PRINCIPAL + "=" + key);
        pb.environment().remove(ApiKeyConfig.KEYS_FILE_ENV);
        pb.environment().put(NotaryKeyManager.ENV_VAR, notaryKeyDir.toString());
        pb.environment().putAll(env);
        pb.redirectErrorStream(true);
        pb.redirectOutput(log.toFile());
        Process child = pb.start();
        boolean cameUp = false;
        Integer authenticatedStatus = null;
        try {
            HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(180);
            while (System.nanoTime() < deadline && child.isAlive() && !cameUp) {
                try {
                    HttpResponse<Void> r = http.send(HttpRequest.newBuilder(
                                    URI.create("http://127.0.0.1:" + port + "/api/notary/public-key"))
                            .timeout(Duration.ofSeconds(5)).GET().build(), HttpResponse.BodyHandlers.discarding());
                    cameUp = r.statusCode() == 200;
                } catch (java.io.IOException notYet) {
                    Thread.sleep(300);
                }
            }
            if (!cameUp && child.isAlive()) {
                fail("the child neither came up nor exited within 180 s");
            }
            if (cameUp) {
                // One authenticated request, so "no key in the log" is tested against a request that carried it.
                authenticatedStatus = http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/actas"))
                        .header("Authorization", "Bearer " + key).timeout(Duration.ofSeconds(10)).GET().build(),
                        HttpResponse.BodyHandlers.discarding()).statusCode();
                Thread.sleep(500);
            }
        } finally {
            if (child.isAlive()) {
                child.descendants().forEach(ProcessHandle::destroyForcibly);
                child.destroy();
                if (!child.waitFor(30, TimeUnit.SECONDS)) {
                    child.destroyForcibly();
                    child.waitFor(30, TimeUnit.SECONDS);
                }
            }
        }
        Integer exit = cameUp ? null : child.exitValue();
        byte[] bytes = Files.readAllBytes(log);
        deleteWhenReleased(log);
        byte[] keyBytes = key.getBytes(StandardCharsets.US_ASCII);
        int keyHits = RawRequestLogDoesNotLeakApiKeyTest.count(bytes, keyBytes);
        Path accessLogs = work.resolve(ACCESS_LOG_DIR);
        if (Files.isDirectory(accessLogs)) {
            try (var files = Files.list(accessLogs)) {
                for (Path file : files.toList()) {
                    keyHits += RawRequestLogDoesNotLeakApiKeyTest.count(Files.readAllBytes(file), keyBytes);
                }
            }
        }
        return new Outcome(cameUp, exit, new String(bytes, StandardCharsets.UTF_8), keyHits, authenticatedStatus);
    }

    /** Windows may hold the just-closed log for a moment after the child exits; retry so @TempDir can clean up. */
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
}
