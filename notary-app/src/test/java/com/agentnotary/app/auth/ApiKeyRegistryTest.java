package com.agentnotary.app.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.agentnotary.app.NotaryApplication;
import com.agentnotary.app.keys.NotaryKeyManager;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.mock.env.MockEnvironment;

/**
 * FIX 1 of 2026-09-24: the key registry, the fail-closed start, the command-line refusal and the bind warning,
 * each fired BOTH ways. Every key is synthetic and generated in memory; the keys-file case writes one to a
 * JUnit temp directory that is deleted after the test.
 */
class ApiKeyRegistryTest {

    private static final String K1 = SyntheticTestApiKeys.freshKey();
    private static final String K2 = SyntheticTestApiKeys.freshKey();

    @Test
    void authenticate_firesBothWays() {
        ApiKeyRegistry r = new ApiKeyRegistry();
        r.register("p1", K1, "test");
        r.register("p2", K2, "test");
        assertEquals(Optional.of("p1"), r.authenticate(K1));
        assertEquals(Optional.of("p2"), r.authenticate(K2));
        assertEquals(Optional.empty(), r.authenticate(SyntheticTestApiKeys.freshKey()));
        assertEquals(Optional.empty(), r.authenticate(null));
        assertEquals(Optional.empty(), r.authenticate(""));
        assertFalse(r.toString().contains("p1"), "toString is value-free: " + r);
    }

    @Test
    void parse_acceptsCommentsAndBlankLines_andRefusesAMalformedEntryWithoutEchoingIt() {
        ApiKeyRegistry r = new ApiKeyRegistry();
        ApiKeyRegistry.parseInto(r, "# keys\n\np1=" + K1 + "\r\np2 = " + K2 + "\n", "test");
        assertEquals(2, r.size());
        assertEquals(Optional.of("p2"), r.authenticate(K2));
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> ApiKeyRegistry.parseInto(new ApiKeyRegistry(), "p1=" + K1 + "\n" + K2, "test"));
        assertTrue(e.getMessage().contains("entry 2"), e.getMessage());
        assertFalse(e.getMessage().contains(K2), "a malformed entry must never be echoed: " + e.getMessage());
    }

    @Test
    void aShortKey_andOneKeyForTwoPrincipals_areRefused_valueFree() {
        IllegalStateException shortKey = assertThrows(IllegalStateException.class,
                () -> new ApiKeyRegistry().register("p1", "too-short-key", "test"));
        assertFalse(shortKey.getMessage().contains("too-short-key"), shortKey.getMessage());
        ApiKeyRegistry r = new ApiKeyRegistry();
        r.register("p1", K1, "test");
        r.register("p1", K2, "test"); // rotation: the same principal may hold two keys
        IllegalStateException shared = assertThrows(IllegalStateException.class, () -> r.register("p2", K1, "test"));
        assertFalse(shared.getMessage().contains(K1), shared.getMessage());
    }

    @Test
    void load_withNoKeyAnywhere_refusesToStart_andWithAnEnvKey_loads() {
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> ApiKeyConfig.load(name -> null, new MockEnvironment(), List.of()));
        assertTrue(e.getMessage().startsWith("Refusing to start: no API key is configured"), e.getMessage());
        assertTrue(e.getMessage().contains(ApiKeyConfig.KEYS_FILE_ENV) && e.getMessage().contains(ApiKeyConfig.KEYS_ENV));

        Map<String, String> env = Map.of(ApiKeyConfig.KEYS_ENV, "p1=" + K1 + ",p2=" + K2);
        ApiKeyRegistry r = ApiKeyConfig.load(env::get, new MockEnvironment(), List.of());
        assertEquals(2, r.size());
        assertEquals(Optional.of("p1"), r.authenticate(K1));
    }

    @Test
    void load_fromAKeysFileNamedByProperty(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("keys.properties");
        Files.writeString(file, "p1=" + K1 + "\n");
        MockEnvironment environment = new MockEnvironment().withProperty(ApiKeyConfig.KEYS_FILE_PROPERTY, file.toString());
        assertEquals(Optional.of("p1"), ApiKeyConfig.load(name -> null, environment, List.of()).authenticate(K1));
    }

    /** A key VALUE supplied as a Spring property (as the command line would) is refused, never used. */
    @Test
    void aKeyValueSuppliedAsAProperty_isRefused_notUsed() {
        MockEnvironment environment = new MockEnvironment().withProperty(ApiKeyConfig.KEYS_ENV, "p1=" + K1);
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> ApiKeyConfig.load(name -> null, environment, List.of()));
        assertTrue(e.getMessage().contains("command line"), e.getMessage());
        assertFalse(e.getMessage().contains(K1), e.getMessage());
    }

    @Test
    void bindWarning_firesForNonLoopbackOrUnset_andNotForLoopback() {
        assertNotNull(ApiKeyConfig.nonLoopbackBindWarningOrNull(null));
        assertNotNull(ApiKeyConfig.nonLoopbackBindWarningOrNull("0.0.0.0"));
        assertNotNull(ApiKeyConfig.nonLoopbackBindWarningOrNull("192.168.1.10"));
        assertNull(ApiKeyConfig.nonLoopbackBindWarningOrNull("127.0.0.1"));
        assertNull(ApiKeyConfig.nonLoopbackBindWarningOrNull("::1"));
        assertTrue(ApiKeyConfig.nonLoopbackBindWarningOrNull("0.0.0.0").startsWith("WARNING"));
    }

    /**
     * The REAL application, started with no key source at all, refuses to start; the same start with the
     * synthetic test source switched back on succeeds - so the refusal is caused by the missing key.
     */
    @Test
    void theRealApplication_withNoKey_refusesToStart_andWithAKey_starts(@TempDir Path keyDir) {
        assumeTrue(System.getenv(ApiKeyConfig.KEYS_ENV) == null && System.getenv(ApiKeyConfig.KEYS_FILE_ENV) == null,
                "this machine has FIDEZ_API_KEYS / FIDEZ_API_KEYS_FILE set; the no-key start cannot be staged");
        System.setProperty(NotaryKeyManager.ENV_VAR, keyDir.toString());
        Exception refused = assertThrows(Exception.class, () -> new SpringApplicationBuilder(NotaryApplication.class)
                .properties("server.port=0", "spring.main.banner-mode=off",
                        "agent-notary.test.synthetic-api-keys=false")
                .run().close());
        Throwable root = refused;
        while (root.getCause() != null) {
            root = root.getCause();
        }
        assertTrue(String.valueOf(root.getMessage()).startsWith("Refusing to start: no API key is configured"),
                "unexpected refusal: " + root);

        try (ConfigurableApplicationContext started = new SpringApplicationBuilder(NotaryApplication.class)
                .properties("server.port=0", "spring.main.banner-mode=off").run()) {
            assertTrue(started.getBean(ApiKeyRegistry.class).size() >= 1);
        }
    }
}
