package com.agentnotary.app.auth;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.BiConsumer;
import java.util.stream.Collectors;

/**
 * The per-principal API keys that authenticate every state-changing request (FIX 1 of 2026-09-24, owner
 * authorisation 15:46; verifier finding 3 of _verifier-fidez-trust-pitch-synthesis-gate-2026-09-24.md: a
 * made-up mandate and action with no credential of any kind obtained a genuine signed acta, HTTP 201).
 *
 * <p><b>What is held.</b> Only the SHA-256 digest of each key and the ONE principal id it is bound to. The
 * raw key is hashed the moment it is registered and never stored, logged, or returned. A presented key is
 * hashed and compared against EVERY entry with {@link MessageDigest#isEqual} and no early exit, so the time
 * taken does not depend on which entry (if any) matched.
 *
 * <p><b>Where keys come from.</b> {@link ApiKeyConfig}: the environment variable {@code FIDEZ_API_KEYS}, a
 * keys file named by {@code FIDEZ_API_KEYS_FILE} / {@code agent-notary.auth.keys-file}, and any in-process
 * {@link Source} bean. Never the command line. Registration is package-private: nothing outside this
 * package, and nothing over HTTP, can add a key.
 */
public final class ApiKeyRegistry {

    /** Shortest key accepted: 32 characters (e.g. 24 random bytes in base64). A short key is refused. */
    public static final int MIN_KEY_LENGTH = 32;

    /** An in-process key source (a Spring bean). Production defines none; the test classpath defines one. */
    public interface Source {
        /** Hands each (principalId, rawKey) pair to the sink. The sink hashes the key immediately. */
        void forEachKey(BiConsumer<String, String> principalAndKey);

        /** A value-free description used in startup log lines and errors. */
        String describe();
    }

    private record Entry(String principalId, byte[] keyDigest) {
    }

    private final List<Entry> entries = new CopyOnWriteArrayList<>();

    /**
     * Registers one key for one principal. Refuses (IllegalStateException, value-free message) a blank
     * principal, a key shorter than {@link #MIN_KEY_LENGTH} or containing whitespace, and a key already bound
     * to a DIFFERENT principal (the binding would be ambiguous). The same principal may hold several keys
     * (rotation).
     */
    synchronized void register(String principalId, String rawKey, String sourceName) {
        if (principalId == null || principalId.isBlank()) {
            throw new IllegalStateException("API key configuration (" + sourceName + "): an entry has no principal id.");
        }
        if (rawKey == null || rawKey.length() < MIN_KEY_LENGTH || rawKey.chars().anyMatch(Character::isWhitespace)) {
            throw new IllegalStateException("API key configuration (" + sourceName + "): the key for one principal is "
                    + "shorter than " + MIN_KEY_LENGTH + " characters or contains whitespace. The key itself is not "
                    + "shown.");
        }
        byte[] digest = sha256(rawKey);
        for (Entry e : entries) {
            if (MessageDigest.isEqual(e.keyDigest(), digest) && !e.principalId().equals(principalId)) {
                throw new IllegalStateException("API key configuration (" + sourceName + "): one key is bound to two "
                        + "different principals. Each key must belong to exactly one principal.");
            }
        }
        entries.add(new Entry(principalId, digest));
    }

    /**
     * Parses {@code principalId=key} lines (blank lines and lines starting with {@code #} are skipped; the
     * split is at the FIRST {@code =}) and registers each. A malformed line is refused by its line number
     * only - its content is never echoed, because it may be a key.
     */
    static void parseInto(ApiKeyRegistry registry, String text, String sourceName) {
        String[] lines = text.split("\\r?\\n");
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i].trim();
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            int eq = line.indexOf('=');
            if (eq <= 0 || eq == line.length() - 1) {
                throw new IllegalStateException("API key configuration (" + sourceName + "): entry " + (i + 1)
                        + " is not of the form principalId=key. Its content is not shown.");
            }
            registry.register(line.substring(0, eq).trim(), line.substring(eq + 1).trim(), sourceName);
        }
    }

    /**
     * The principal the presented key is bound to, or empty for a missing or unknown key. Constant-time over
     * the whole registry: every entry is compared, the loop never breaks early.
     */
    public Optional<String> authenticate(String presentedKey) {
        if (presentedKey == null || presentedKey.isEmpty()) {
            return Optional.empty();
        }
        byte[] digest = sha256(presentedKey);
        String match = null;
        for (Entry e : entries) {
            boolean equal = MessageDigest.isEqual(e.keyDigest(), digest);
            if (equal && match == null) {
                match = e.principalId();
            }
        }
        return Optional.ofNullable(match);
    }

    public int size() {
        return entries.size();
    }

    public int principalCount() {
        Set<String> principals = entries.stream().map(Entry::principalId).collect(Collectors.toSet());
        return principals.size();
    }

    /** Value-free on purpose: no principal ids, no digests. */
    @Override
    public String toString() {
        return "ApiKeyRegistry[" + size() + " key(s)]";
    }

    private static byte[] sha256(String value) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available in this JVM", e);
        }
    }
}
