package com.agentnotary.sdk;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.networknt.schema.JsonSchema;
import com.networknt.schema.JsonSchemaFactory;
import com.networknt.schema.SchemaLocation;
import com.networknt.schema.SchemaValidatorsConfig;
import com.networknt.schema.SpecVersion;
import com.networknt.schema.ValidationMessage;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The Fidez v0 schema set and the one validator that decides whether a document IS one of them.
 *
 * <p><b>Where these schemas come from, and why that is the whole point.</b> Every schema in
 * {@code schemas/v0/} was derived field by field from an artifact this system ACTUALLY EMITTED -
 * {@code demo/output/acta1.json}, {@code acta2.json}, {@code acta3.json}, {@code mandate.json}, and the
 * request bodies {@code demo/run-demo.sh} really POSTs - and NOT from the interface document
 * {@code SDK-MCP-INTERFACE-v0.md}, which pins {@code agent-notary-acta/v2} while the code has emitted
 * {@code v3} since 2026-09-19. The document went stale in two days and nothing reported it. A schema
 * derived from the artifact cannot be stale on arrival, and a schema WIRED INTO THE BUILD cannot go
 * stale quietly afterwards: the next format bump turns a check red instead of rotting a document.
 *
 * <p><b>Two things here are deliberately strict, and both are load-bearing.</b>
 * {@code fidez-acta.schema.json} pins {@code actaFormatVersion} to a closed enum,
 * {@code agent-notary-acta/v4} and {@code agent-notary-acta/v5} and nothing else, so a bump to any
 * other version fails the build. Every object schema sets {@code additionalProperties: false}, so an ADDED field
 * fails it too. Without those two the schemas would validate everything forever and detect nothing,
 * which is worse than having no check at all.
 *
 * <p>Format assertions are ENABLED, so {@code "format": "date-time"} actually rejects a bad timestamp
 * instead of merely annotating it. In JSON Schema 2020-12 format is an annotation by default; a
 * validator left on the default would silently accept {@code "occurredAt": "not a date"}.
 *
 * <p>There is deliberately NO MCP protocol layer in this module - not built, not stubbed, not
 * designed. The scope line is mechanical: if any file here imports an MCP library, the line was
 * crossed.
 */
public final class FidezSchemas {

    /** The namespace every {@code $id} and every {@code $ref} in the set uses. */
    public static final String NAMESPACE = "https://fidez.dev/schemas/current/";

    /** The namespace of the FROZEN set for acta format v3. Immutable by definition. */
    public static final String FROZEN_V3_NAMESPACE = "https://fidez.dev/schemas/frozen/acta-v3/";

    /**
     * Where the schema files sit on the classpath. The repo-root {@code schemas/} directory is the
     * ONE canonical copy; this module puts it on its own classpath from there rather than keeping a
     * duplicate, so the two can never disagree.
     */
    public static final String CLASSPATH_RESOURCE_DIR = "schemas/current/";

    /** Where the frozen v3 set sits on the classpath. */
    public static final String FROZEN_V3_RESOURCE_DIR = "schemas/frozen/acta-v3/";

    /** The same location as {@link #CLASSPATH_RESOURCE_DIR}, in the form the validator factory wants. */
    public static final String CLASSPATH_PREFIX = "classpath:" + CLASSPATH_RESOURCE_DIR;

    public static final String ACTA = "fidez-acta.schema.json";
    public static final String MANDATE = "fidez-mandate.schema.json";
    public static final String MANDATE_REQUEST = "fidez-mandate-request.schema.json";
    public static final String MANDATE_SNAPSHOT = "fidez-mandate-snapshot.schema.json";
    public static final String ACTION_EVENT_REQUEST = "fidez-action-event-request.schema.json";
    public static final String ACTION_EVENT_CORE = "fidez-action-event-core.schema.json";
    public static final String RAIL_CONFIRMATION = "fidez-rail-confirmation.schema.json";
    public static final String HUMAN_APPROVAL = "fidez-human-approval.schema.json";
    public static final String LEDGER_EFFECT = "fidez-ledger-effect.schema.json";
    public static final String LEDGER_ACCOUNT_REF = "fidez-ledger-account-ref.schema.json";
    public static final String VERDICT = "fidez-verdict.schema.json";
    public static final String INGEST_REFUSAL = "fidez-ingest-refusal.schema.json";

    /** The complete set, in the order a reader should meet them: receipt first, then its parts. */
    public static final List<String> ALL = List.of(
            ACTA, MANDATE_SNAPSHOT, ACTION_EVENT_CORE, LEDGER_EFFECT, LEDGER_ACCOUNT_REF, VERDICT,
            RAIL_CONFIRMATION, HUMAN_APPROVAL,
            MANDATE, MANDATE_REQUEST, ACTION_EVENT_REQUEST, INGEST_REFUSAL);

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static final JsonSchemaFactory FACTORY = JsonSchemaFactory.getInstance(
            SpecVersion.VersionFlag.V202012,
            builder -> builder.schemaMappers(mappers -> mappers.mapPrefix(NAMESPACE, CLASSPATH_PREFIX)));

    private static final JsonSchemaFactory FROZEN_V3_FACTORY = JsonSchemaFactory.getInstance(
            SpecVersion.VersionFlag.V202012,
            builder -> builder.schemaMappers(mappers -> mappers.mapPrefix(
                    FROZEN_V3_NAMESPACE, "classpath:" + FROZEN_V3_RESOURCE_DIR)));

    private static final Map<String, JsonSchema> FROZEN_V3_CACHE = new ConcurrentHashMap<>();

    private static final SchemaValidatorsConfig CONFIG = buildConfig();

    private static final Map<String, JsonSchema> CACHE = new ConcurrentHashMap<>();

    private FidezSchemas() {
    }

    private static SchemaValidatorsConfig buildConfig() {
        SchemaValidatorsConfig config = new SchemaValidatorsConfig();
        // Without this, "format": "date-time" is an ANNOTATION and never rejects anything - the exact
        // shape of an inert check this project has shipped before.
        config.setFormatAssertionsEnabled(Boolean.TRUE);
        return config;
    }

    /** The parsed, cached schema for one member of the set. */
    public static JsonSchema schema(String schemaFileName) {
        requireKnown(schemaFileName);
        return CACHE.computeIfAbsent(schemaFileName,
                name -> FACTORY.getSchema(SchemaLocation.of(NAMESPACE + name), CONFIG));
    }

    private static void requireKnown(String schemaFileName) {
        if (!ALL.contains(schemaFileName)) {
            throw new IllegalArgumentException("Not a Fidez v0 schema: " + schemaFileName
                    + ". The set is " + ALL);
        }
    }

    /**
     * Every way {@code instance} fails {@code schemaFileName}, sorted, one readable line each, each
     * naming the location that failed. An EMPTY list means it conforms.
     */
    /**
     * Every way {@code instance} fails the FROZEN acta-v3 schema of the same name. This is what the
     * stored HISTORICAL corpus is validated against - actas emitted before the v4 bump, which a
     * holder may still present years from now. It is a strictly smaller guarantee than
     * {@link #violations(String, JsonNode)}: it says a SAVED FILE still matches a SAVED SCHEMA, and
     * says nothing at all about what the system emits today. That distinction is the whole reason
     * the v3 -> v4 bump of 2026-09-22 passed every schema test that existed at the time.
     */
    public static List<String> violationsAgainstFrozenV3(String schemaFileName, JsonNode instance) {
        requireKnown(schemaFileName);
        JsonSchema schema = FROZEN_V3_CACHE.computeIfAbsent(schemaFileName,
                name -> FROZEN_V3_FACTORY.getSchema(SchemaLocation.of(FROZEN_V3_NAMESPACE + name), CONFIG));
        return readable(schema.validate(instance));
    }

    public static List<String> violations(String schemaFileName, JsonNode instance) {
        return readable(schema(schemaFileName).validate(instance));
    }

    private static List<String> readable(Set<ValidationMessage> messages) {
        List<String> out = new ArrayList<>(messages.size());
        for (ValidationMessage m : messages) {
            out.add(m.getInstanceLocation() + ": " + m.getMessage());
        }
        out.sort(Comparator.naturalOrder());
        return List.copyOf(out);
    }

    public static List<String> violations(String schemaFileName, String json) {
        return violations(schemaFileName, parse(json));
    }

    public static List<String> violationsInFile(String schemaFileName, Path jsonFile) {
        try {
            return violations(schemaFileName, MAPPER.readTree(jsonFile.toFile()));
        } catch (IOException e) {
            throw new UncheckedIOException("Could not read " + jsonFile, e);
        }
    }

    /**
     * Throws unless {@code instance} conforms. This is what the client calls on every request it is
     * about to send and on every response it just received, so a drift is a named failure at the
     * boundary instead of a wrong value read three layers later.
     *
     * @param whatItIs how to name the document in the error, e.g. "the acta returned by POST /api/actions"
     */
    public static void requireValid(String schemaFileName, JsonNode instance, String whatItIs) {
        List<String> violations = violations(schemaFileName, instance);
        if (!violations.isEmpty()) {
            throw new FidezSchemaViolation(schemaFileName, whatItIs, violations);
        }
    }

    public static JsonNode parse(String json) {
        try {
            return MAPPER.readTree(json);
        } catch (IOException e) {
            throw new UncheckedIOException("Not parseable JSON", e);
        }
    }

    public static ObjectMapper mapper() {
        return MAPPER;
    }

    /** A document did not match the schema it claims to be. Carries every violation, not just the first. */
    public static final class FidezSchemaViolation extends RuntimeException {

        private static final long serialVersionUID = 1L;

        private final transient List<String> violations;
        private final String schemaFileName;

        FidezSchemaViolation(String schemaFileName, String whatItIs, List<String> violations) {
            super(whatItIs + " does not match " + schemaFileName + " (" + violations.size()
                    + " violation(s)): " + String.join("; ", violations));
            this.schemaFileName = schemaFileName;
            this.violations = List.copyOf(violations);
        }

        public List<String> violations() {
            return violations;
        }

        public String schemaFileName() {
            return schemaFileName;
        }
    }

    /**
     * Reads the canonical schema directory from the filesystem rather than the classpath. Used by the
     * build-time check to prove that what is ON the classpath is the same set that is IN the repo, so
     * a stale copy in {@code target/classes} cannot make the check pass on its own.
     */
    public static List<String> fileNamesOnDisk(Path schemasV0Dir) {
        try (var stream = Files.list(schemasV0Dir)) {
            return stream.map(p -> p.getFileName().toString())
                    .filter(n -> n.endsWith(".schema.json"))
                    .sorted()
                    .toList();
        } catch (IOException e) {
            throw new UncheckedIOException("Could not list " + schemasV0Dir, e);
        }
    }
}
