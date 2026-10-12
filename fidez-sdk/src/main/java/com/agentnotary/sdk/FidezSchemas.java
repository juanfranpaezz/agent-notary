package com.agentnotary.sdk;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.core.exc.StreamConstraintsException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.DecimalNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.networknt.schema.JsonSchema;
import com.networknt.schema.JsonSchemaFactory;
import com.networknt.schema.SchemaLocation;
import com.networknt.schema.SchemaValidatorsConfig;
import com.networknt.schema.SpecVersion;
import com.networknt.schema.ValidationMessage;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.math.BigDecimal;
import java.math.BigInteger;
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

    /** The parse a schema verdict is DEFINED over (T-FZ-01 A1, verifier 2026-10-06): JSON numbers keep their exact
     *  decimal value, then {@link #exactNumbers} normalises them. A binary double reads 1e-100000000 as 0.0 - an
     *  integer - so the schema and the Java acta parser (which refuses it) disagreed; as an exact decimal it is a
     *  fraction, and the integral values are bounded by the schema's int64 range. */
    private static final ObjectMapper EXACT_DECIMAL_MAPPER =
            new ObjectMapper().enable(DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS);

    /** The digits of one number the JSON reader accepts by default; the Java acta parser refuses a longer one. */
    private static final int MAX_NUMBER_DIGITS = StreamReadConstraints.defaults().getMaxNumberLength();

    /**
     * D3, verifier 2026-10-12: the SAME reader with its limit on the digits of one number lifted. It is used only after
     * the strict reader refused a document (for that limit, or for a scale beyond an int), and only behind
     * {@link ScaleSafeParser}, which never converts a number of more than {@link #MAX_NUMBER_DIGITS} digits but stands in
     * a value beyond every range for it. So the lifted limit costs memory proportional to the document and no big-number
     * arithmetic: the CPU-pin class of A1 (1e100000000) cannot come back through it.
     */
    private static final ObjectMapper LONG_NUMBER_MAPPER = new ObjectMapper(JsonFactory.builder()
            .streamReadConstraints(StreamReadConstraints.builder().maxNumberLength(Integer.MAX_VALUE).build()).build())
            .enable(DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS);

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

    /**
     * Text that is not JSON (or JSON beyond a parser limit, e.g. nested deeper than 1000) is not a throw: it is ONE named
     * violation at the document root ("$: not parseable JSON ..."), like any other way a document fails the schema (D3 and
     * X01, verifier 2026-10-12). {@link #parse(String)} still throws, which {@code FidezClient} relies on.
     */
    public static List<String> violations(String schemaFileName, String json) {
        JsonNode tree;
        try {
            tree = parse(json);
        } catch (UncheckedIOException notParseable) {
            if (notParseable.getCause() instanceof JsonProcessingException cause) {
                return notParseableViolations(schemaFileName, cause);
            }
            throw notParseable;
        }
        return violations(schemaFileName, tree);
    }

    private static List<String> notParseableViolations(String schemaFileName, JsonProcessingException cause) {
        requireKnown(schemaFileName);
        com.fasterxml.jackson.core.JsonLocation where = cause.getLocation();
        String at = where == null || where.getLineNr() < 0 ? ""
                : " (line " + where.getLineNr() + ", column " + where.getColumnNr() + ")";
        return List.of("$: not parseable JSON" + at + ": " + cause.getOriginalMessage());
    }

    public static List<String> violationsInFile(String schemaFileName, Path jsonFile) {
        try {
            JsonNode tree;
            try {
                tree = EXACT_DECIMAL_MAPPER.readTree(jsonFile.toFile());
            } catch (NumberFormatException | StreamConstraintsException beyondTheReaderLimits) {
                tree = readScaleSafe(LONG_NUMBER_MAPPER.createParser(jsonFile.toFile()));
            }
            return violations(schemaFileName, exactNumbers(tree));
        } catch (JsonProcessingException notParseable) {
            return notParseableViolations(schemaFileName, notParseable);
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

    /** Beyond this many integer digits a number is clamped (see {@link #exactNumbers}). */
    private static final int MAX_EXACT_INTEGER_DIGITS = 30;

    /**
     * Normalises the numbers of an exact-decimal tree (T-FZ-01 A1, verifier 2026-10-06) so the validator compares them
     * correctly: its range keywords read an integral-valued decimal written with an exponent (1e19, 1e100000000)
     * through a wrapping long conversion and ACCEPT it (measured, networknt 1.4.3, FidezSchemasNumberBoundsTest), while
     * a double-read tree makes 1e-100000000 the integer 0. An integral value becomes an integer (a long when it fits,
     * else a BigInteger, clamped to +/-10^30 beyond 30 digits: the sign and "outside every range" are all a range keyword
     * needs, and materialising 10^100000000 would be the CPU pin the Java parser refuses). A fraction stays a decimal,
     * which the integer type refuses. The result is what the Java acta parser decides: an exact integer in range.
     */
    static JsonNode exactNumbers(JsonNode node) {
        if (node instanceof ObjectNode object) {
            for (String name : java.util.stream.StreamSupport.stream(
                    java.util.Spliterators.spliteratorUnknownSize(object.fieldNames(), 0), false).toList()) {
                object.set(name, exactNumbers(object.get(name)));
            }
            return object;
        }
        if (node instanceof ArrayNode array) {
            for (int i = 0; i < array.size(); i++) {
                array.set(i, exactNumbers(array.get(i)));
            }
            return array;
        }
        if (node instanceof DecimalNode decimal) {
            BigDecimal value = decimal.decimalValue();
            BigDecimal stripped;
            try {
                stripped = value.signum() == 0 ? BigDecimal.ZERO : value.stripTrailingZeros();
            } catch (ArithmeticException overflow) {
                // D2, verifier 2026-10-12: 100e2147483647 threw ArithmeticException (Overflow) out of violations(String).
                // Stripping overflows only when the scale is already near Integer.MIN_VALUE, i.e. an integer of more
                // than 2^31 digits: clamped like every integer beyond MAX_EXACT_INTEGER_DIGITS, so the range keyword
                // names it (the Java parser refuses it as ACTA_JSON_TYPE_MISMATCH).
                return JsonNodeFactory.instance.numberNode(
                        BigInteger.TEN.pow(MAX_EXACT_INTEGER_DIGITS).multiply(BigInteger.valueOf(value.signum())));
            }
            if (stripped.scale() > 0) {
                return node;   // a fraction: the integer type refuses it
            }
            BigInteger integer;
            if ((long) stripped.precision() - stripped.scale() > MAX_EXACT_INTEGER_DIGITS) {
                integer = BigInteger.TEN.pow(MAX_EXACT_INTEGER_DIGITS).multiply(BigInteger.valueOf(stripped.signum()));
            } else {
                integer = stripped.toBigIntegerExact();
            }
            return integer.bitLength() < 64 ? JsonNodeFactory.instance.numberNode(integer.longValue())
                    : JsonNodeFactory.instance.numberNode(integer);
        }
        return node;
    }

    public static JsonNode parse(String json) {
        try {
            JsonNode tree;
            try {
                tree = EXACT_DECIMAL_MAPPER.readTree(json);
            } catch (NumberFormatException | StreamConstraintsException beyondTheReaderLimits) {
                tree = readScaleSafe(LONG_NUMBER_MAPPER.createParser(json));
            }
            return exactNumbers(tree);
        } catch (IOException e) {
            throw new UncheckedIOException("Not parseable JSON", e);
        }
    }

    /**
     * D2, verifier 2026-10-12: a number whose exponent is beyond the int scale of a BigDecimal (1e-2147483648,
     * 1e2147483649) made the exact-decimal reader throw a raw NumberFormatException out of {@link #parse} and
     * {@link #violationsInFile}. Only then is the document read again, with such a number read as a stand-in of the same
     * verdict class, so the schema NAMES the refusal: a zero mantissa is 0 (an integer, as 0e-100000000 is), a positive
     * exponent is beyond every range (maximum / minimum), a negative one is a non-zero fraction (integer expected). The
     * Java acta parser decides the same classes (ACTA_JSON_TYPE_MISMATCH, or 0).
     */
    private static JsonNode readScaleSafe(com.fasterxml.jackson.core.JsonParser parser) throws IOException {
        try (com.fasterxml.jackson.core.JsonParser p = new ScaleSafeParser(parser)) {
            JsonNode tree = EXACT_DECIMAL_MAPPER.readTree(p);
            return tree == null ? com.fasterxml.jackson.databind.node.MissingNode.getInstance() : tree;
        }
    }

    private static final class ScaleSafeParser extends com.fasterxml.jackson.core.util.JsonParserDelegate {
        ScaleSafeParser(com.fasterxml.jackson.core.JsonParser delegate) {
            super(delegate);
        }

        /**
         * D3, verifier 2026-10-12: true when the number under the cursor has more digits than the reader accepts by
         * default (1000; the reader counts digits, not the point, the sign or the exponent mark). Such a number is valid
         * JSON that the Java acta parser refuses; here it is never converted, a value beyond every range stands in.
         */
        private boolean beyondTheDigitLimit() throws IOException {
            JsonToken token = currentToken();
            if ((token != JsonToken.VALUE_NUMBER_INT && token != JsonToken.VALUE_NUMBER_FLOAT)
                    || getTextLength() <= MAX_NUMBER_DIGITS) {
                return false;   // a token of at most the limit in characters cannot hold more digits than the limit
            }
            return getText().chars().filter(c -> c >= '0' && c <= '9').count() > MAX_NUMBER_DIGITS;
        }

        private BigInteger beyondEveryRange() throws IOException {
            return BigInteger.TEN.pow(MAX_EXACT_INTEGER_DIGITS + 1)
                    .multiply(BigInteger.valueOf(getText().startsWith("-") ? -1 : 1));
        }

        @Override
        public NumberType getNumberType() throws IOException {
            if (beyondTheDigitLimit()) {
                return currentToken() == JsonToken.VALUE_NUMBER_INT ? NumberType.BIG_INTEGER : NumberType.BIG_DECIMAL;
            }
            return super.getNumberType();
        }

        @Override
        public NumberTypeFP getNumberTypeFP() throws IOException {
            return beyondTheDigitLimit() ? NumberTypeFP.BIG_DECIMAL : super.getNumberTypeFP();
        }

        @Override
        public BigInteger getBigIntegerValue() throws IOException {
            return beyondTheDigitLimit() ? beyondEveryRange() : super.getBigIntegerValue();
        }

        @Override
        public BigDecimal getDecimalValue() throws IOException {
            if (beyondTheDigitLimit()) {
                return new BigDecimal(beyondEveryRange());
            }
            try {
                return super.getDecimalValue();
            } catch (NumberFormatException beyondTheDecimalScale) {
                String number = getText();
                int exponent = Math.max(number.indexOf('e'), number.indexOf('E'));
                if (exponent < 0 || exponent + 1 >= number.length()) {
                    throw beyondTheDecimalScale;   // not the exponent case: keep the reader's own failure
                }
                if (number.substring(0, exponent).chars().noneMatch(c -> c >= '1' && c <= '9')) {
                    return BigDecimal.ZERO;
                }
                BigInteger sign = BigInteger.valueOf(number.startsWith("-") ? -1 : 1);
                return number.charAt(exponent + 1) == '-'
                        ? new BigDecimal(sign, MAX_EXACT_INTEGER_DIGITS + 1)
                        : new BigDecimal(BigInteger.TEN.pow(MAX_EXACT_INTEGER_DIGITS + 1).multiply(sign));
            }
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
