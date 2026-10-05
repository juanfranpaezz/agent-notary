package com.agentnotary.core.acta;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;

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
        mapper.enable(SerializationFeature.INDENT_OUTPUT);
        return mapper;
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

    public static ActaRecord fromJson(String json) {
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
        } catch (com.fasterxml.jackson.core.JsonParseException e) {
            String m = e.getOriginalMessage() == null ? "" : e.getOriginalMessage();
            if (m.contains("Duplicate field")) {
                throw new IllegalArgumentException(DUPLICATE_KEY_CODE + ": " + m + ". A JSON document that "
                        + "carries one key twice says two different things depending on which parser reads "
                        + "it (this one keeps the last occurrence; a first-wins parser and a human reading "
                        + "top-down keep the first), so a single signature would appear to cover both "
                        + "readings. The document is refused rather than resolved.", e);
            }
            throw new IllegalArgumentException("Could not parse acta JSON: " + e.getMessage(), e);
        } catch (Exception e) {
            throw new IllegalArgumentException("Could not parse acta JSON: " + e.getMessage(), e);
        }
        String controlKeyRefusal = v4ControlKeyRefusalOrNull(document, record);
        if (controlKeyRefusal != null) {
            throw new IllegalArgumentException(controlKeyRefusal);
        }
        String refusalKeyRefusal = refusalNullKeyRefusalOrNull(document, record);
        if (refusalKeyRefusal != null) {
            throw new IllegalArgumentException(refusalKeyRefusal);
        }
        return record;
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
