package com.agentnotary.app.keys;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import com.agentnotary.app.auth.ApiKeyConfig;
import com.agentnotary.app.auth.SyntheticTestApiKeys;
import java.io.IOException;
import java.io.UncheckedIOException;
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
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.CleanupMode;
import org.junit.jupiter.api.io.TempDir;

/**
 * REAL WIRING: the actual {@code NotaryApplication} main in a child JVM, with the plaintext opt-in
 * REMOVED from its environment (the surefire JVM carries it; the ceremony machine will not). The
 * passphrase reaches the child exactly as in production - the environment variable - and the whole
 * child output is searched for it.
 */
class EncryptedKeyChildJvmStartupTest {

    /**
     * Gate fix F7 (2026-09-26): JUnit's own cleanup of a static {@code @TempDir} fails the whole class ("Failed to
     * close extension context") when a just-destroyed child JVM still holds a file handle on Windows - seen once
     * in 9 runs. JUnit's cleanup is off; {@link #deleteWorkDirectoryToleratingWindowsFileLocks()} does it instead.
     */
    @TempDir(cleanup = CleanupMode.NEVER)
    static Path work;

    @AfterAll
    static void deleteWorkDirectoryToleratingWindowsFileLocks() throws InterruptedException {
        IOException last = null;
        for (int attempt = 1; attempt <= 5; attempt++) {
            try {
                if (Files.exists(work)) {
                    try (Stream<Path> paths = Files.walk(work)) {
                        for (Path p : paths.sorted(Comparator.reverseOrder()).toList()) {
                            Files.deleteIfExists(p);
                        }
                    }
                }
                return;
            } catch (IOException | UncheckedIOException e) {
                last = e instanceof IOException io ? io : ((UncheckedIOException) e).getCause();
                Thread.sleep(500L * attempt);
            }
        }
        // A test-only directory of throwaway keys; leaving it is not a test failure. Said, not hidden.
        System.err.println("NOTE: could not delete the test temp directory " + work + " after 5 attempts ("
                + last.getClass().getSimpleName() + ": a file is still locked, typically by a child JVM that Windows "
                + "has not finished tearing down). Left for the OS temp cleanup.");
    }

    private static Path keyDir;
    private static String passphrase;
    private static String publicPem;

    private record Outcome(boolean cameUp, Integer exitCode, String output, String servedPublicKey) {
    }

    @BeforeAll
    static void encryptedKeyDirectory() throws Exception {
        keyDir = work.resolve("encrypted-keys");
        passphrase = "child-jvm-test-" + UUID.randomUUID();
        String p = passphrase;
        new NotaryKeyManager(keyDir.toString(), confirm -> p.toCharArray(), false);
        publicPem = Files.readString(keyDir.resolve("notary-public.pem"), StandardCharsets.UTF_8);
        assertTrue(Files.readString(keyDir.resolve("notary-private.key"), StandardCharsets.UTF_8)
                .startsWith(PassphraseKeyFileCodec.BEGIN));
    }

    @Test
    void rightPassphraseInTheEnvironment_startsWithoutTheOptIn_andServesTheSameKey() throws Exception {
        Outcome o = run(List.of(), List.of(), passphrase);
        assertTrue(o.cameUp(), "the notary must start with the right passphrase; output was:\n" + tail(o.output()));
        assertEquals(publicPem, o.servedPublicKey(), "the served public key must be the pem on disk");
        assertFalse(o.output().contains(passphrase), "the passphrase must never reach the output");
    }

    @Test
    void wrongPassphrase_exitsNonZero_withTheRefusal() throws Exception {
        String wrong = "child-jvm-wrong-" + UUID.randomUUID();
        Outcome o = run(List.of(), List.of(), wrong);
        assertExitedWith(o, "did not decrypt");
        assertFalse(o.output().contains(passphrase) || o.output().contains(wrong));
    }

    @Test
    void noPassphrase_exitsNonZero_withTheRefusal() throws Exception {
        Outcome o = run(List.of(), List.of(), null);
        assertExitedWith(o, "is ENCRYPTED and no passphrase was given");
    }

    @Test
    void passphraseAsDashD_isRefused_evenWhenTheEnvironmentHoldsTheRightOne() throws Exception {
        Outcome o = run(List.of("-D" + KeyPassphraseSource.ENV_VAR + "=" + passphrase), List.of(), passphrase);
        assertExitedWith(o, "system property");
        assertFalse(o.output().contains(passphrase));
    }

    @Test
    void passphraseAsAnApplicationArgument_isRefused_andNotEchoed() throws Exception {
        Outcome o = run(List.of(), List.of("--agent-notary.key.passphrase=" + passphrase), passphrase);
        assertExitedWith(o, "mentions a passphrase");
        assertFalse(o.output().contains(passphrase));
    }

    private static void assertExitedWith(Outcome o, String refusal) {
        assertFalse(o.cameUp(), "the notary must NOT come up");
        assertNotNull(o.exitCode());
        assertNotEquals(0, o.exitCode(), "a refusal must exit non-zero");
        assertTrue(o.output().contains(refusal), "missing refusal '" + refusal + "'; output tail:\n" + tail(o.output()));
    }

    private static String tail(String s) {
        return s.length() <= 3000 ? s : s.substring(s.length() - 3000);
    }

    @Test
    void plaintextKey_withoutTheOptInInTheEnvironment_refusesToStart_andNamesTheMigration() throws Exception {
        Path plainDir = work.resolve("plaintext-keys");
        new NotaryKeyManager(plainDir.toString(), confirm -> null, true);
        Outcome o = run(plainDir, List.of(), List.of(), null);
        assertExitedWith(o, "is NOT encrypted");
        assertTrue(o.output().contains(EncryptKeyFileCommand.NAME));
    }

    /**
     * Gate fix F1 (2026-09-26): on the plaintext opt-in path no passphrase is ever consulted, so the -D refusal
     * inside {@link KeyPassphraseSource} never ran and the notary started with the value in its command line.
     * The refusal now happens in main, unconditionally.
     */
    @Test
    void passphraseAsDashD_isRefused_alsoOnThePlaintextOptInPath_whereNoPassphraseIsConsulted() throws Exception {
        Path plainDir = work.resolve("plaintext-keys-dash-d");
        new NotaryKeyManager(plainDir.toString(), confirm -> null, true);
        String value = "child-jvm-dash-d-" + UUID.randomUUID();
        Outcome o = run(plainDir, List.of("-D" + NotaryKeyManager.ALLOW_PLAINTEXT_ENV_VAR + "=true",
                "-D" + KeyPassphraseSource.ENV_VAR + "=" + value), List.of(), null);
        assertExitedWith(o, "system property");
        assertFalse(o.output().contains(value), "the -D value must never be echoed");
    }

    /**
     * Gate fix F6 (2026-09-26): the plaintext opt-in is exactly "true". "TRUE" (here as a -D, the environment
     * opt-in removed) used to be accepted; now it is a refusal to start on a plaintext key.
     */
    @Test
    void plaintextOptInSpelledTRUE_isNotTheOptIn_soAPlaintextKeyRefusesToStart() throws Exception {
        Path plainDir = work.resolve("plaintext-keys-upper-true");
        new NotaryKeyManager(plainDir.toString(), confirm -> null, true);
        Outcome o = run(plainDir, List.of("-D" + NotaryKeyManager.ALLOW_PLAINTEXT_ENV_VAR + "=TRUE"), List.of(), null);
        assertExitedWith(o, "is NOT encrypted");
    }

    private static Outcome run(List<String> jvmArgs, List<String> appArgs, String envPassphrase) throws Exception {
        return run(keyDir, jvmArgs, appArgs, envPassphrase);
    }

    private static Outcome run(Path keyDir, List<String> jvmArgs, List<String> appArgs, String envPassphrase)
            throws Exception {
        int port;
        try (ServerSocket s = new ServerSocket(0, 0, InetAddress.getLoopbackAddress())) {
            port = s.getLocalPort();
        }
        String classpath = System.getProperty("surefire.test.class.path", System.getProperty("java.class.path"));
        String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        Path log = Files.createTempFile(work, "child-notary-", ".log");
        List<String> cmd = new ArrayList<>();
        cmd.add(java);
        cmd.addAll(jvmArgs);
        cmd.addAll(List.of("-cp", classpath, "com.agentnotary.app.NotaryApplication", "--server.port=" + port,
                "--agent-notary.test.synthetic-api-keys=false"));
        cmd.addAll(appArgs);
        ProcessBuilder pb = new ProcessBuilder(cmd);
        Map<String, String> env = pb.environment();
        env.put(ApiKeyConfig.KEYS_ENV, "key-guard-principal=" + SyntheticTestApiKeys.freshKey());
        env.remove(ApiKeyConfig.KEYS_FILE_ENV);
        env.put(NotaryKeyManager.ENV_VAR, keyDir.toString());
        env.remove(NotaryKeyManager.ALLOW_PLAINTEXT_ENV_VAR);
        env.remove(KeyPassphraseSource.ENV_VAR);
        if (envPassphrase != null) {
            env.put(KeyPassphraseSource.ENV_VAR, envPassphrase);
        }
        pb.redirectErrorStream(true);
        pb.redirectOutput(log.toFile());
        Process child = pb.start();
        String served = null;
        try {
            HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(180);
            while (System.nanoTime() < deadline && child.isAlive() && served == null) {
                try {
                    HttpResponse<String> r = http.send(HttpRequest.newBuilder(
                                    URI.create("http://127.0.0.1:" + port + "/api/notary/public-key"))
                            .timeout(Duration.ofSeconds(5)).GET().build(), HttpResponse.BodyHandlers.ofString());
                    if (r.statusCode() == 200) {
                        served = r.body();
                    }
                } catch (java.io.IOException notYet) {
                    Thread.sleep(300);
                }
            }
            if (served == null && child.isAlive()) {
                fail("the child neither came up nor exited within 180 s");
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
        boolean cameUp = served != null;
        Integer exit = cameUp ? null : child.waitFor(30, TimeUnit.SECONDS) ? child.exitValue() : null;
        String output = new String(Files.readAllBytes(log), StandardCharsets.UTF_8);
        return new Outcome(cameUp, exit, output, served);
    }
}
