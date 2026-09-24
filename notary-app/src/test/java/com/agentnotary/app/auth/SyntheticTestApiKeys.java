package com.agentnotary.app.auth;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.WeakHashMap;
import java.util.function.BiConsumer;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;

/**
 * TEST CLASSPATH ONLY - never packaged. Supplies the synthetic API keys the HTTP tests need now that every
 * state-changing endpoint requires one (FIX 1 of 2026-09-24). Every key is 32 random bytes from
 * {@link SecureRandom}, generated in memory, never written anywhere, never printed.
 *
 * <p>As a {@link ApiKeyRegistry.Source} bean it contributes ONE key at startup, so the fail-closed start check
 * passes in the test context. {@link #keyFor} then issues one key per (running registry, principal) on first
 * use and registers it through the package-private {@code ApiKeyRegistry.register} - which is why this class
 * lives in the {@code auth} package. The bean is switched off with
 * {@code agent-notary.test.synthetic-api-keys=false}, which is how the refuse-to-start test gets a context
 * with no key at all.
 */
@Component
@ConditionalOnProperty(name = "agent-notary.test.synthetic-api-keys", havingValue = "true", matchIfMissing = true)
public class SyntheticTestApiKeys implements ApiKeyRegistry.Source {

    public static final String STARTUP_PRINCIPAL = "synthetic-startup-principal";

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Map<ApiKeyRegistry, Map<String, String>> ISSUED =
            Collections.synchronizedMap(new WeakHashMap<>());

    @Override
    public void forEachKey(BiConsumer<String, String> principalAndKey) {
        principalAndKey.accept(STARTUP_PRINCIPAL, freshKey());
    }

    @Override
    public String describe() {
        return "synthetic in-memory test key source (test classpath only)";
    }

    /** A new random key that no registry knows. */
    public static String freshKey() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /** The key bound to {@code principal} in THIS running registry, issued and registered on first use. */
    public static String keyFor(ApiKeyRegistry registry, String principal) {
        synchronized (ISSUED) {
            Map<String, String> perRegistry = ISSUED.computeIfAbsent(registry, r -> new HashMap<>());
            return perRegistry.computeIfAbsent(principal, p -> {
                String key = freshKey();
                registry.register(p, key, "synthetic test key");
                return key;
            });
        }
    }

    /** JSON headers carrying {@code Authorization: Bearer <the principal's key>}. */
    public static HttpHeaders jsonHeadersFor(ApiKeyRegistry registry, String principal) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        headers.setBearerAuth(keyFor(registry, principal));
        return headers;
    }

    /** {@code body} wrapped with the principal's credential, for {@code TestRestTemplate.postFor*}. */
    public static <T> HttpEntity<T> authenticated(ApiKeyRegistry registry, String principal, T body) {
        return new HttpEntity<>(body, jsonHeadersFor(registry, principal));
    }
}
