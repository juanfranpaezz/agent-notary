package com.agentnotary.core.acta;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.databind.DeserializationContext;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.cfg.CoercionAction;
import com.fasterxml.jackson.databind.cfg.CoercionInputShape;
import com.fasterxml.jackson.databind.deser.std.StdScalarDeserializer;
import com.fasterxml.jackson.databind.exc.MismatchedInputException;
import com.fasterxml.jackson.databind.module.SimpleModule;
import com.fasterxml.jackson.databind.type.LogicalType;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.fasterxml.jackson.datatype.jsr310.deser.InstantDeserializer;
import java.io.IOException;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.time.Instant;
import java.util.function.Function;
import java.util.stream.Collectors;

/** The one Jackson configuration used to write and read an acta, shared by the app and the CLI. */
public final class ActaJson {

    private static final ObjectMapper MAPPER = build();

    private ActaJson() {
    }

    private static ObjectMapper build() {
        ObjectMapper mapper = new ObjectMapper();
        mapper.registerModule(new JavaTimeModule());
        mapper.disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);
        // B17, 2026-09-22: a document carrying amountMinor TWICE (999999 first, 100 last) parsed to
        // the LAST value, so the verifier re-hashed 100, everything matched and OVERALL=PASS, while a
        // human reading the file top-down, and any first-wins parser, saw 999999. One file, two
        // meanings, one valid signature. A duplicate key is now a parse REFUSAL, not a silent choice.
        mapper.enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION);
        // B24, 2026-09-22: an attacker-authored top-level summary property rode inside an acta. Jackson
        // DROPPED it, so no hash and no signature covered it, and the file still printed OVERALL=PASS:
        // the verifier PASS was a statement about the fields it knew, never about the file it was
        // handed, and nothing said so. An unknown property is now a parse REFUSAL.
        mapper.enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES);
        // Verifier 2026-10-05 D2 (action A2): Jackson COERCED values the acta schema rejects. A payment signed
        // for 70000 whose file read 70000.5 (truncated) or "70000" (a string) re-hashed to the signed value and
        // verified PASS: the receipt a human reads and the value the signature covers differed, one file with
        // two meanings, the class B17 refuses for duplicate keys. The parse is now strict where the schema is:
        // text fields take JSON strings only, boolean fields JSON booleans only, integer fields JSON numbers whose
        // value is an exact integer that fits the field (70000.0 is accepted: JSON Schema 2020-12 counts it as
        // the integer 70000, one meaning), date-time fields date-time strings only (no epoch numbers).
        mapper.coercionConfigFor(LogicalType.Textual)
                .setCoercion(CoercionInputShape.Integer, CoercionAction.Fail)
                .setCoercion(CoercionInputShape.Float, CoercionAction.Fail)
                .setCoercion(CoercionInputShape.Boolean, CoercionAction.Fail);
        mapper.coercionConfigFor(LogicalType.Boolean)
                .setCoercion(CoercionInputShape.Integer, CoercionAction.Fail)
                .setCoercion(CoercionInputShape.Float, CoercionAction.Fail)
                .setCoercion(CoercionInputShape.String, CoercionAction.Fail);
        mapper.registerModule(strictScalars());
        mapper.enable(SerializationFeature.INDENT_OUTPUT);
        return mapper;
    }

    /** Registered AFTER JavaTimeModule, so its Instant deserializer wins. Null and absent keep the pre-A2 meaning
     *  (0 for a primitive, null for a wrapper); only the JSON TYPE of a present value is tightened. */
    private static SimpleModule strictScalars() {
        SimpleModule module = new SimpleModule("acta-strict-scalars");
        module.addDeserializer(long.class, new StrictIntegral<>(long.class, BigInteger::longValueExact, 0L));
        module.addDeserializer(Long.class, new StrictIntegral<>(Long.class, BigInteger::longValueExact, null));
        module.addDeserializer(int.class, new StrictIntegral<>(int.class, BigInteger::intValueExact, 0));
        module.addDeserializer(Integer.class, new StrictIntegral<>(Integer.class, BigInteger::intValueExact, null));
        module.addDeserializer(Instant.class, new StrictInstant());
        return module;
    }

    /** An integer field: a JSON number whose exact decimal value is an integer in the field's range. */
    private static final class StrictIntegral<T extends Number> extends StdScalarDeserializer<T> {
        /** A long holds at most 19 decimal digits; no integer field of an acta is wider. */
        private static final int MAX_INTEGER_DIGITS = 19;
        private final transient Function<BigInteger, T> exact;
        private final T nullValue;

        StrictIntegral(Class<T> type, Function<BigInteger, T> exact, T nullValue) {
            super(type);
            this.exact = exact;
            this.nullValue = nullValue;
        }

        @Override
        @SuppressWarnings("unchecked")
        public T deserialize(JsonParser p, DeserializationContext ctxt) throws IOException {
            BigDecimal value;
            if (p.hasToken(JsonToken.VALUE_NUMBER_INT)) {
                value = new BigDecimal(p.getBigIntegerValue());
            } else if (p.hasToken(JsonToken.VALUE_NUMBER_FLOAT)) {
                try {
                    value = p.getDecimalValue();
                } catch (NumberFormatException e) {
                    // D2, verifier 2026-10-12: an exponent beyond the int scale of a BigDecimal (1e-2147483648,
                    // 1e2147483649) is not representable, and the raw NumberFormatException was refused only as "Could
                    // not parse acta JSON", with no code. A zero mantissa is the integer 0 (as 0e-100000000 is); any
                    // other such number is astronomically far from every integer field: the named type mismatch.
                    if (!zeroMantissa(p.getText())) {
                        return (T) ctxt.reportInputMismatch(this, "the number %s is not an exact integer in the range"
                                + " of the field (its exponent is beyond the decimal scale)", p.getText());
                    }
                    value = BigDecimal.ZERO;
                }
            } else {
                return (T) ctxt.handleUnexpectedToken(handledType(), p);
            }
            try {
                // A1, verifier 2026-10-06 (a regression from 082df43): toBigIntegerExact materialises 10^exponent, so a
                // 13-character 1e100000000 pinned the CPU for minutes. The size is bounded FIRST, from the decimal's
                // scale and precision alone (no big-number arithmetic): a fraction, or more than 19 integer digits,
                // is refused before any conversion.
                BigDecimal stripped = value.signum() == 0 ? BigDecimal.ZERO : value.stripTrailingZeros();
                if (stripped.scale() > 0 || (long) stripped.precision() - stripped.scale() > MAX_INTEGER_DIGITS) {
                    return (T) ctxt.handleWeirdNumberValue(handledType(), value,
                            "not an exact integer in the range of the field");
                }
                return exact.apply(stripped.toBigIntegerExact());
            } catch (ArithmeticException e) {
                return (T) ctxt.handleWeirdNumberValue(handledType(), value,
                        "not an exact integer in the range of the field");
            }
        }

        /** True when every digit before the exponent of a JSON number is 0 (D2: "0e-2147483648" is the integer 0). */
        private static boolean zeroMantissa(String number) {
            int exponent = Math.max(number.indexOf('e'), number.indexOf('E'));
            String mantissa = exponent < 0 ? number : number.substring(0, exponent);
            return mantissa.chars().noneMatch(c -> c >= '1' && c <= '9');
        }

        @Override
        public T getNullValue(DeserializationContext ctxt) {
            return nullValue;
        }

        @Override
        public LogicalType logicalType() {
            return LogicalType.Integer;
        }
    }

    /** A date-time field: a JSON string, and not one the time module would read as an epoch number. */
    private static final class StrictInstant extends StdScalarDeserializer<Instant> {
        /**
         * RFC 3339 section 5.6 date-time: full-date "T" full-time, time-offset = "Z" / ("+" / "-") hh ":" mm. D1, verifier
         * 2026-10-12: hour 00-23, minute and second 00-59. Any two digits matched before, and the JDK reader then moved
         * 24:00:00 to the next midnight and any :60 to :59, so a same-instant respelling of a signed acta verified PASS
         * while the schema refused the file. DECISION: second 60 is refused even on a genuine leap second (the schema
         * pattern says the same): Java cannot represent it, the notary never writes it, and reading it as :59 would be a
         * second spelling of one signed instant.
         */
        private static final java.util.regex.Pattern RFC_3339_DATE_TIME = java.util.regex.Pattern.compile(
                "\\d{4}-\\d{2}-\\d{2}[Tt]([01]\\d|2[0-3]):[0-5]\\d:[0-5]\\d(\\.\\d+)?([Zz]|[+-]\\d{2}:\\d{2})");

        StrictInstant() {
            super(Instant.class);
        }

        @Override
        public Instant deserialize(JsonParser p, DeserializationContext ctxt) throws IOException {
            if (!p.hasToken(JsonToken.VALUE_STRING)) {
                return (Instant) ctxt.handleUnexpectedToken(Instant.class, p);
            }
            String raw = p.getText();
            String text = raw.trim();
            if (!text.isEmpty() && text.chars().allMatch(c -> (c >= '0' && c <= '9') || c == '.' || c == '-')) {
                return (Instant) ctxt.handleWeirdStringValue(Instant.class, text,
                        "an epoch number is not a date-time string");
            }
            // A4, verifier 2026-10-06: Jackson read +0000, +00 (and +00:00:00) as the same instant, so a signed acta
            // verified PASS while the schema (format date-time = RFC 3339 section 5.6) rejects the file. Only Z or a
            // +hh:mm / -hh:mm offset passes. DECISION: -00:00 is REFUSED. The RFC 3339 grammar admits it, but RFC 3339
            // section 4.3 gives it another meaning than Z ("the offset to local time is unknown"), the notary never
            // writes it, and the project's schema validator rejects it: refusing keeps one meaning per file.
            if (!RFC_3339_DATE_TIME.matcher(raw).matches() || raw.endsWith("-00:00")) {
                return (Instant) ctxt.handleWeirdStringValue(Instant.class, raw,
                        "not an RFC 3339 date-time with a Z or a +hh:mm / -hh:mm offset");
            }
            return InstantDeserializer.INSTANT.deserialize(p, ctxt);
        }

        @Override
        public LogicalType logicalType() {
            return LogicalType.DateTime;
        }
    }

    /** Refusal token: a string at a date-time position that is not an RFC 3339 date-time (verifier 2026-10-06, A5). */
    public static final String DATE_TIME_FORMAT_CODE = "ACTA_JSON_DATE_TIME_FORMAT";

    /**
     * Verifier 2026-10-06 action A5: a malformed date-time STRING was refused as "has a JSON type the acta schema does
     * not allow", which is wrong for a string at a string position. An epoch number written as a string keeps the
     * type-mismatch code (a number in disguise; ActaJsonStrictScalarTypesTest pins the code) with this wording.
     */
    private static String dateTimeRefusal(String at, Object value) {
        String text = String.valueOf(value);
        String shown = text.length() > 64 ? text.substring(0, 64) + "..." : text;
        String trimmed = text.trim();
        boolean epoch = !trimmed.isEmpty()
                && trimmed.chars().allMatch(c -> (c >= '0' && c <= '9') || c == '.' || c == '-');
        String why = " The acta writes every date-time as an RFC 3339 date-time (full-date T full-time, hour 00-23, "
                + "minute and second 00-59, with Z or a "
                + "+hh:mm / -hh:mm offset; -00:00, the RFC 3339 unknown-local-offset form, is refused), and any other "
                + "spelling is refused rather than interpreted, so the instant verified is the instant the file states.";
        return epoch
                ? TYPE_MISMATCH_CODE + ": the value at " + at + " is the string \"" + shown + "\", an epoch number "
                        + "written as a string, not an RFC 3339 date-time." + why
                : DATE_TIME_FORMAT_CODE + ": the value at " + at + " is the string \"" + shown + "\", which is not "
                        + "an RFC 3339 date-time." + why;
    }

    public static String toJson(ActaRecord record) {
        try {
            return MAPPER.writeValueAsString(record);
        } catch (Exception e) {
            throw new IllegalStateException("Could not serialize acta to JSON", e);
        }
    }

    /** Refusal token: the document carries the same key twice, so it says two different things. */
    public static final String DUPLICATE_KEY_CODE = "ACTA_JSON_DUPLICATE_KEY";

    /** Refusal token: the document carries a property this build acta shape does not define, so the
     *  file contains bytes that no coreHash and no signature cover. */
    public static final String UNKNOWN_FIELD_CODE = "ACTA_JSON_UNKNOWN_FIELD";

    /** Refusal token: a value has a JSON type the acta schema does not allow at that position (verifier
     *  2026-10-05 D2), so the parser would have converted it and the file would not read as what was signed. */
    public static final String TYPE_MISMATCH_CODE = "ACTA_JSON_TYPE_MISMATCH";

    /** Code of a refusal for text that is not JSON, or JSON beyond a parser limit other than number length. */
    public static final String NOT_PARSEABLE_CODE = "ACTA_JSON_NOT_PARSEABLE";

    /** Refusal token: the document lacks a key the acta schema marks required (verifier 2026-10-06, action A2). */
    public static final String MISSING_REQUIRED_KEY_CODE = "ACTA_JSON_MISSING_REQUIRED_KEY";

    /**
     * The keys the acta schema (schemas/current/fidez-acta.schema.json and the schemas it references) lists as required
     * at each object position, by dotted path ("*" = any item of an array). Conditional requirements (the v5 controls
     * and the refusal facts) are not listed: the format gate and the signature refuse those documents.
     * ActaJsonAbsentRequiredKeyRefusalTest (notary-core) derives the same lists from the schema files and
     * ActaStrictParseSchemaAgreementTest (notary-app) compares the behaviour with the schema validator.
     */
    static final java.util.Map<String, java.util.List<String>> REQUIRED_KEYS = java.util.Map.of(
            "", java.util.List.of("actaId", "notaryTimestamp", "railTimestampOrNull", "mandateSnapshot", "event",
                    "railConfirmationOrNull", "approvalOrNull", "cumulativeDayTotalMinorIncludingThis", "ledgerEffect",
                    "maxTimestampSkewSeconds", "verdicts", "previousHash", "coreHash", "hash", "signatureAlgorithm",
                    "signatureBase64", "notaryPublicKeyBase64", "evidenceGrade", "chainSeq", "actaFormatVersion",
                    "approvalFirstUse", "railTransactionFirstUse", "actaSalt", "evidenceSource", "bodyErasedAt",
                    "clientActionRefOrNull"),
            "mandateSnapshot", java.util.List.of("mandateId", "version", "perTransactionMaxMinor", "perDayMaxMinor",
                    "allowedCurrencies", "counterpartyAllowList", "counterpartyDenyList",
                    "approvalRequiredThresholdMinor", "validFrom", "validUntil", "principalId", "approverAllowList"),
            "refusal", java.util.List.of("code", "attemptedAmountMinor", "attemptedAsset", "ledgerEventRef"),
            "event", java.util.List.of("actionType", "counterpartyId", "amountMinor", "currency", "railReference",
                    "agentIntentHash", "occurredAt"),
            "railConfirmationOrNull", java.util.List.of("railTransactionId", "amountMinor", "currency",
                    "counterpartyId"),
            "approvalOrNull", java.util.List.of("approvalId", "approverId", "approvedAt", "validUntil", "mandateId",
                    "mandateVersion", "counterpartyId", "amountMinor", "currency", "approvalSignatureBase64"),
            "ledgerEffect", java.util.List.of("debitAccountRef", "creditAccountRef", "debitPreBalanceMinor",
                    "debitPostBalanceMinor", "creditPreBalanceMinor", "creditPostBalanceMinor"),
            "ledgerEffect.debitAccountRef", java.util.List.of("scope", "idRef", "currency"),
            "ledgerEffect.creditAccountRef", java.util.List.of("scope", "idRef", "currency"),
            "verdicts.*", java.util.List.of("rule", "pass", "code", "detail"));

    /**
     * Verifier 2026-10-06 action A2: an absent required key was read as the field default (0, false, an empty list,
     * null), so a signed acta whose value WAS that default re-hashed clean and verified OVERALL PASS without the key
     * while the schema rejects the document (23 signed documents in the verifier cross-check). Checked on the document
     * BEFORE the record parse, so the refusal names the key. Applies to an acta that declares v4 or v5; one declaring
     * an older version, or none, is governed by its frozen schema and refused by name by the format gate, so it is
     * left to that gate exactly as before.
     */
    static String missingRequiredKeyRefusalOrNull(JsonNode document) {
        if (document == null || !document.isObject()) {
            return null;   // the full parse reports it with its own code
        }
        JsonNode version = document.get("actaFormatVersion");
        if (version == null || !version.isTextual() || (!ActaCanonical.ACTA_FORMAT_VERSION.equals(version.asText())
                && !ActaCanonical.ACTA_FORMAT_VERSION_V5.equals(version.asText()))) {
            // Not a v4/v5 acta: an older version, or none (the superseded formats before the version key). The format
            // gate refuses those BY NAME after the parse (ActaTamperAdversarialTest, ChainAuditorAdversarialTest), so
            // they are left to it exactly as before.
            return null;
        }
        return missingRequiredKey(document, "", "");
    }

    private static String missingRequiredKey(JsonNode node, String at, String shape) {
        if (node.isObject()) {
            java.util.List<String> required = REQUIRED_KEYS.get(shape);
            if (required != null) {
                for (String key : required) {
                    if (!node.has(key)) {
                        return MISSING_REQUIRED_KEY_CODE + ": the acta has no key " + key + " at "
                                + (at.isEmpty() ? "the top level" : at) + ", and the acta schema requires it there. A "
                                + "reader that took the absent key as its default (0, false, an empty list, null) would "
                                + "verify a value the file does not show, so the document is refused.";
                    }
                }
            }
            java.util.Iterator<java.util.Map.Entry<String, JsonNode>> fields = node.fields();
            while (fields.hasNext()) {
                java.util.Map.Entry<String, JsonNode> field = fields.next();
                String refusal = missingRequiredKey(field.getValue(),
                        at.isEmpty() ? field.getKey() : at + "." + field.getKey(),
                        shape.isEmpty() ? field.getKey() : shape + "." + field.getKey());
                if (refusal != null) {
                    return refusal;
                }
            }
        } else if (node.isArray()) {
            for (int i = 0; i < node.size(); i++) {
                String refusal = missingRequiredKey(node.get(i), at + "." + i, shape + ".*");
                if (refusal != null) {
                    return refusal;
                }
            }
        }
        return null;
    }

    private static JsonNode treeOrNull(String json) {
        try {
            return MAPPER.readTree(json);
        } catch (Exception e) {
            return null;   // the full parse below reports it with its own code
        }
    }

    /**
     * D3 and X01, verifier 2026-10-12: a number literal of more than 1000 digits is VALID JSON that the reader refuses
     * with a StreamConstraintsException (raw, or wrapped as the cause of a mapping exception), and a truncated file ends
     * in an end-of-input failure; both were a bare "Could not parse acta JSON" with no code. A number beyond the limit is
     * the named type mismatch (it cannot be the exact integer of any field); any other failure of the reader itself (a
     * nesting-depth limit, an end of input) is NOT_PARSEABLE. Null when the failure is not the reader's.
     */
    private static String parserFailureRefusalOrNull(Throwable failure) {
        for (Throwable t = failure; t != null; t = t.getCause()) {
            if (t instanceof com.fasterxml.jackson.core.exc.StreamConstraintsException limit
                    && String.valueOf(limit.getMessage()).startsWith("Number value length")) {
                return TYPE_MISMATCH_CODE + ": a number literal in this document is longer than the JSON reader accepts "
                        + "(1000 digits), so it cannot be the exact integer of any acta field and no value is read "
                        + "from it. The document is refused rather than truncated or approximated. Original parser "
                        + "message: " + limit.getMessage();
            }
            if (t instanceof com.fasterxml.jackson.core.exc.StreamReadException reader) {
                return NOT_PARSEABLE_CODE + ": Could not parse acta JSON: " + reader.getMessage();
            }
        }
        return null;
    }

    public static ActaRecord fromJson(String json) {
        String missingKey = missingRequiredKeyRefusalOrNull(treeOrNull(json));
        if (missingKey != null) {
            throw new IllegalArgumentException(missingKey);
        }
        ActaRecord record;
        JsonNode document;
        try {
            record = MAPPER.readValue(json, ActaRecord.class);
            document = MAPPER.readTree(json);
        } catch (com.fasterxml.jackson.databind.exc.UnrecognizedPropertyException e) {
            throw new IllegalArgumentException(UNKNOWN_FIELD_CODE + ": this acta carries the property "
                    + e.getPropertyName() + ", which " + ActaCanonical.ACTA_FORMAT_VERSION + " does not "
                    + "define. Nothing in the acta coreHash or its signature covers an undefined "
                    + "property, so a reader that ignored it would be verifying a DIFFERENT document "
                    + "from the one it was handed. If this acta came from a NEWER build it will declare "
                    + "a newer actaFormatVersion and must be verified by that build verifier: this one "
                    + "signs and verifies " + ActaCanonical.ACTA_FORMAT_VERSION + " and "
                    + ActaCanonical.ACTA_FORMAT_VERSION_V5 + " only. Original parser "
                    + "message: " + e.getOriginalMessage(), e);
        } catch (MismatchedInputException e) {
            String at = e.getPath().stream()
                    .map(r -> r.getFieldName() != null ? r.getFieldName() : String.valueOf(r.getIndex()))
                    .collect(Collectors.joining("."));
            if (e instanceof com.fasterxml.jackson.databind.exc.InvalidFormatException f
                    && f.getTargetType() == Instant.class) {
                throw new IllegalArgumentException(dateTimeRefusal(at, f.getValue()), e);
            }
            throw new IllegalArgumentException(TYPE_MISMATCH_CODE + ": the value at " + at + " has a JSON type the "
                    + "acta schema does not allow there. A reader that converted it (a string or a fractional "
                    + "number read as an integer, a number or a boolean read as text, a number read as a date-time) "
                    + "would verify a value the file does not show, so the document is refused. Original parser "
                    + "message: " + e.getOriginalMessage(), e);
        } catch (com.fasterxml.jackson.core.JsonParseException e) {
            String m = e.getOriginalMessage() == null ? "" : e.getOriginalMessage();
            if (m.contains("Duplicate field")) {
                throw new IllegalArgumentException(DUPLICATE_KEY_CODE + ": " + m + ". A JSON document that "
                        + "carries one key twice says two different things depending on which parser reads "
                        + "it (this one keeps the last occurrence; a first-wins parser and a human reading "
                        + "top-down keep the first), so a single signature would appear to cover both "
                        + "readings. The document is refused rather than resolved.", e);
            }
            // X01, verifier 2026-10-12: text that is not JSON (12., a truncated file) was refused with no code
            throw new IllegalArgumentException(NOT_PARSEABLE_CODE + ": Could not parse acta JSON: " + e.getMessage(), e);
        } catch (Exception e) {
            String named = parserFailureRefusalOrNull(e);
            throw new IllegalArgumentException(named != null ? named : "Could not parse acta JSON: " + e.getMessage(), e);
        }
        String controlKeyRefusal = v4ControlKeyRefusalOrNull(document, record);
        if (controlKeyRefusal != null) {
            throw new IllegalArgumentException(controlKeyRefusal);
        }
        String refusalKeyRefusal = refusalNullKeyRefusalOrNull(document, record);
        if (refusalKeyRefusal != null) {
            throw new IllegalArgumentException(refusalKeyRefusal);
        }
        String explicitNull = explicitNullRefusalOrNull(document, "");
        if (explicitNull != null) {
            throw new IllegalArgumentException(explicitNull);
        }
        String duplicateItem = duplicateItemRefusalOrNull(document);
        if (duplicateItem != null) {
            throw new IllegalArgumentException(duplicateItem);
        }
        return record;
    }

    /** Refusal token: a list the acta schema marks uniqueItems carries one item twice (verifier 2026-10-06, A3). */
    public static final String DUPLICATE_ITEM_CODE = "ACTA_JSON_DUPLICATE_ITEM";

    /** The mandate snapshot lists the schema marks uniqueItems (fidez-mandate-snapshot.schema.json). */
    static final java.util.List<String> UNIQUE_ITEM_LISTS = java.util.List.of("allowedCurrencies",
            "counterpartyAllowList", "counterpartyDenyList", "approverAllowList");

    /**
     * Verifier 2026-10-06 action A3: a duplicated item in a uniqueItems list collapsed into the parsed Set, so a signed
     * acta re-hashed clean and verified OVERALL PASS while the schema rejects the document and the file shows a list
     * that no hash and no signature cover. Checked on the document, where the duplicate is still visible.
     */
    static String duplicateItemRefusalOrNull(JsonNode document) {
        JsonNode snapshot = document.get("mandateSnapshot");
        if (snapshot == null || !snapshot.isObject()) {
            return null;
        }
        for (String list : UNIQUE_ITEM_LISTS) {
            JsonNode items = snapshot.get(list);
            if (items == null || !items.isArray()) {
                continue;
            }
            java.util.Set<JsonNode> seen = new java.util.HashSet<>();
            for (JsonNode item : items) {
                if (!seen.add(item)) {
                    String shown = item.toString();
                    return DUPLICATE_ITEM_CODE + ": mandateSnapshot." + list + " carries the item "
                            + (shown.length() > 64 ? shown.substring(0, 64) + "..." : shown) + " more than once. The "
                            + "acta schema requires distinct items there (uniqueItems) and the parse keeps a set, so "
                            + "the file would show a list that no hash and no signature cover. The document is refused "
                            + "rather than read as the shorter list.";
                }
            }
        }
        return null;
    }

    /**
     * The only positions where the acta schema (schemas/current/fidez-acta.schema.json and the schemas it references)
     * allows JSON null, as dotted paths. No array item and nothing below an array is nullable there, so a concrete path
     * with an index never matches. ActaStrictParseSchemaAgreementTest (notary-app) sets every position it reaches to
     * null and requires the schema and this list to agree in both directions.
     */
    static final java.util.Set<String> NULLABLE_POSITIONS = java.util.Set.of(
            "railTimestampOrNull", "railConfirmationOrNull", "approvalOrNull", "bodyErasedAt", "clientActionRefOrNull",
            "event.railReference", "event.agentIntentHash", "mandateSnapshot.approvalRequiredThresholdMinor",
            "approvalOrNull.validUntil", "approvalOrNull.approvalSignatureBase64");

    /**
     * 2026-10-06, the open item of the A1/A2 round: an explicit JSON null on a field the acta schema marks non-nullable
     * was read as the field's default (0 for an amount or a balance, an empty list, a null object), so a signed acta
     * whose value was 0 (or an empty list) re-hashed to the signed value and verified OVERALL PASS after the value was
     * replaced by null, while the schema rejects the document: the file a human reads and the value the signature
     * covers differed. Measured at 082df43: 6 such signed actas. An explicit null is now refused everywhere except at
     * {@link #NULLABLE_POSITIONS}. Runs after the v4 control-key and refusal-key guards, which keep their own codes.
     */
    static String explicitNullRefusalOrNull(JsonNode node, String at) {
        if (node.isObject()) {
            java.util.Iterator<java.util.Map.Entry<String, JsonNode>> fields = node.fields();
            while (fields.hasNext()) {
                java.util.Map.Entry<String, JsonNode> field = fields.next();
                String path = at.isEmpty() ? field.getKey() : at + "." + field.getKey();
                String refusal = field.getValue().isNull()
                        ? (NULLABLE_POSITIONS.contains(path) ? null : nullRefusal(path))
                        : explicitNullRefusalOrNull(field.getValue(), path);
                if (refusal != null) {
                    return refusal;
                }
            }
        } else if (node.isArray()) {
            for (int i = 0; i < node.size(); i++) {
                String path = at + "." + i;
                String refusal = node.get(i).isNull() ? nullRefusal(path) : explicitNullRefusalOrNull(node.get(i), path);
                if (refusal != null) {
                    return refusal;
                }
            }
        }
        return null;
    }

    private static String nullRefusal(String path) {
        return TYPE_MISMATCH_CODE + ": the value at " + path + " is null, and the acta schema does not allow null there. "
                + "A reader that took the null as the field's default (0 for an amount or a balance, an empty list, "
                + "no object) would verify a value the file does not show, so the document is refused.";
    }

    /**
     * Verifier 2026-10-05 D1 (action A1): a genuine signed v5 PAYMENT acta whose JSON was edited to carry
     * {@code "refusal": null} parsed to a record with no refusal facts, re-hashed clean and verified OVERALL PASS
     * (CLI exit 0), while the acta schema refuses it (refusal must be an object) and the build before P3-F refused
     * it as an unknown property. The {@code refusal} key may appear only carrying refusal facts, never as null, on
     * any acta version: the KEY is checked here, on the document, because the parse drops the null.
     */
    static String refusalNullKeyRefusalOrNull(JsonNode document, ActaRecord record) {
        if (!document.has("refusal") || record.refusal() != null) {
            return null;
        }
        return "ACTA_FORMAT_UNSUPPORTED: this acta's JSON carries the key refusal with the value null. The key "
                + "may appear only on a refusal acta, carrying its refusal facts. A null would be dropped by the "
                + "parser, so the record would re-hash clean while the file carries bytes that no hash and no "
                + "signature cover. The document is refused rather than verified without them.";
    }

    /**
     * Gate amend 2026-09-25, frozen AC-1.8: a v4 acta whose JSON carries a four-controls key is refused
     * WHATEVER THE KEY'S VALUE. {@link ActaCanonical#formatRejectionReasonOrNull} only sees the parsed
     * record, and the parse loses two of those values: {@code "counterpartyNewUnderMandate" : null} stays
     * null, and a snapshot {@code "newCounterpartyRequiresApproval"} of {@code false} or {@code null} is
     * normalised to absent. Such a v4 record re-hashed clean and verified OVERALL PASS (exit 0 in the CLI)
     * while the file carried bytes that no hash and no signature cover. The KEY is therefore checked here,
     * on the document. A v4 record that still carries the value after the parse is left to the
     * record-level refusal, which reports the same {@code ACTA_FORMAT_UNSUPPORTED} code.
     */
    static String v4ControlKeyRefusalOrNull(JsonNode document, ActaRecord record) {
        if (!ActaCanonical.ACTA_FORMAT_VERSION.equals(record.actaFormatVersion())) {
            return null;
        }
        JsonNode snapshot = document.get("mandateSnapshot");
        // Run 2 (N5): the same guard for the rolling-window keys, whose null values the parser also drops.
        String offendingKey = null;
        for (String key : java.util.List.of("counterpartyNewUnderMandate", "rollingWindowTotalMinorIncludingThis",
                "rollingWindowCountIncludingThis", "monthTotalMinorIncludingThis", "monthPeriodKey",
                "counterpartyPeriodTotalMinorIncludingThis", "counterpartyPeriodKey", "refusal")) {
            if (offendingKey == null && document.has(key)) {
                offendingKey = key;
            }
        }
        for (String key : java.util.List.of("newCounterpartyRequiresApproval", "rollingWindowSeconds",
                "rollingWindowMaxMinor", "rollingWindowMaxCount", "perMonthMaxMinor", "capTimeZone",
                "perCounterpartyMaxMinor", "perCounterpartyPeriod", "perCounterpartyRollingSeconds")) {
            if (offendingKey == null && snapshot != null && snapshot.has(key)) {
                offendingKey = "mandateSnapshot." + key;
            }
        }
        if (offendingKey == null) {
            return null;
        }
        if (ActaCanonical.formatRejectionReasonOrNull(record) != null) {
            return null;   // the value survived the parse, so the verifier refuses it by the same code
        }
        return "ACTA_FORMAT_UNSUPPORTED: this acta declares " + ActaCanonical.ACTA_FORMAT_VERSION + " but its JSON "
                + "carries the four-controls key "
                + offendingKey
                + ", which " + ActaCanonical.ACTA_FORMAT_VERSION + " never signs. Its value (null, or false, "
                + "which is stored as absent) would be dropped by the parser, so the record would re-hash clean "
                + "while the file carries bytes that no hash and no signature cover. The document is refused, "
                + "whatever the key's value, rather than verified without them.";
    }
}
