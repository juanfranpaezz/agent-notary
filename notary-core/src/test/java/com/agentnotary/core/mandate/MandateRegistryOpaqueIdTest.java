package com.agentnotary.core.mandate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.model.MandateRequest;
import java.math.BigInteger;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/**
 * Round 5 (2026-09-25, S65b): mandate ids are opaque - 128 random bits, {@code mandate-<32 lowercase hex>} - so an
 * id reveals neither how many mandates exist nor whether a neighbouring id does. Until round 4 they were
 * {@code mandate-1}, {@code mandate-2}, ... from one global counter, which made the number an upper bound on the
 * registrations of every principal and every lower id guessable.
 */
class MandateRegistryOpaqueIdTest {

    private static final Pattern SHAPE = Pattern.compile("mandate-[0-9a-f]{32}");
    private static final int N = 1000;

    private static MandateRequest request(String principal) {
        return new MandateRequest(principal, "agent-1", null, Instant.parse("2027-01-01T00:00:00Z"),
                10_000L, 25_000L, Set.of("USD"), Set.of(), Set.of(), null, Set.of(), 100_000L);
    }

    @Test
    void idsAreOpaqueDistinctAndCarryNoOrder() {
        MandateRegistry registry = new MandateRegistry();
        List<String> ids = new ArrayList<>();
        for (int i = 0; i < N; i++) {
            ids.add(registry.register(request(i % 2 == 0 ? "acme" : "globex")).mandateId());
        }
        assertEquals(N, new HashSet<>(ids).size(), "every id distinct");
        assertEquals(N, registry.registeredCount());
        int ascendingPairs = 0;
        for (int i = 0; i < N; i++) {
            String id = ids.get(i);
            assertTrue(SHAPE.matcher(id).matches(), "opaque shape: " + id);
            String hex = id.substring(MandateRegistry.MANDATE_ID_PREFIX.length());
            assertFalse(hex.chars().allMatch(Character::isDigit), "must not be a counter: " + id);
            if (i > 0 && new BigInteger(hex, 16).compareTo(
                    new BigInteger(ids.get(i - 1).substring(MandateRegistry.MANDATE_ID_PREFIX.length()), 16)) > 0) {
                ascendingPairs++;
            }
        }
        // A counter gives N-1 = 999 ascending consecutive pairs; 128 random bits give Binomial(999, 1/2): mean 499.5,
        // standard deviation 15.8, so 400..600 is a +-6 sigma band (false-alarm probability below 1e-8).
        assertTrue(ascendingPairs > 400 && ascendingPairs < 600,
                "consecutive ids must carry no order; ascending pairs = " + ascendingPairs + " of " + (N - 1));
        // every issued id resolves to its own mandate; a guessed neighbour resolves to nothing
        for (String id : ids) {
            assertEquals(id, registry.latest(id).orElseThrow().mandateId());
        }
        assertTrue(registry.latest(MandateRegistry.MANDATE_ID_PREFIX + "0".repeat(32)).isEmpty());
    }

    @Test
    void registeredCountCountsIdsNotVersions() {
        MandateRegistry registry = new MandateRegistry();
        assertEquals(0, registry.registeredCount());
        String id = registry.register(request("acme")).mandateId();
        assertEquals(1, registry.registeredCount());
        registry.amend(id, request("acme"));
        assertEquals(1, registry.registeredCount(), "an amendment adds a version, not an id");
        assertEquals(2, registry.allVersions(id).size());
        registry.register(request("globex"));
        assertEquals(2, registry.registeredCount());
    }
}
