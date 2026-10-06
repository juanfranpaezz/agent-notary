package com.agentnotary.core.acta;

import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Verifier 2026-10-06 action A2: an absent key that the acta schema marks required was read as the field default
 * (0, false, an empty list, null), so a signed acta whose value WAS that default re-hashed clean and verified OVERALL
 * PASS without the key, while the schema rejects the document (23 such signed documents in the verifier cross-check).
 * The required lists are READ FROM THE SCHEMA FILES here (schemas/current, $ref followed by file name), not copied
 * from the implementation, so the test follows the schema if it moves.
 */
class ActaJsonAbsentRequiredKeyRefusalTest {

    private static final String MISSING_CODE = "ACTA_JSON_MISSING_REQUIRED_KEY";

    /** Every {pointer of an object, key present there, "required" or "optional"} the schema walk reaches. */
    static void presentKeys(JsonNode schema, JsonNode doc, String ptr, List<String[]> out) {
        JsonNode s = ActaParseHardeningFixtures.resolve(schema);
        if (doc.isObject()) {
            List<String> required = new ArrayList<>();
            s.path("required").forEach(r -> required.add(r.asText()));
            JsonNode props = s.path("properties");
            List<String> names = new ArrayList<>();
            doc.fieldNames().forEachRemaining(names::add);
            for (String f : names) {
                out.add(new String[] {ptr, f, required.contains(f) ? "required" : "optional"});
                if (props.has(f)) {
                    presentKeys(props.get(f), doc.get(f), ptr + "/" + f, out);
                }
            }
        } else if (doc.isArray()) {
            for (int i = 0; i < doc.size(); i++) {
                presentKeys(s.path("items"), doc.get(i), ptr + "/" + i, out);
            }
        }
    }

    static String removed(ObjectNode doc, String ptr, String key) {
        ObjectNode copy = doc.deepCopy();
        ((ObjectNode) (ptr.isEmpty() ? copy : copy.at(ptr))).remove(key);
        return copy.toString();
    }

    @Test
    void everySchemaRequiredKeyRemovedFromASignedActaIsRefusedAtParse() throws Exception {
        int removals = 0;
        List<String> notRefused = new ArrayList<>();
        for (Map.Entry<String, ObjectNode> d : ActaParseHardeningFixtures.signedDocs().entrySet()) {
            assertTrue(ActaParseHardeningFixtures.verifiesPass(d.getValue().toString()),
                    "precondition: the genuine " + d.getKey() + " verifies PASS");
            List<String[]> keys = new ArrayList<>();
            presentKeys(ActaParseHardeningFixtures.schemaFile("fidez-acta.schema.json"), d.getValue(), "", keys);
            for (String[] k : keys) {
                if (!k[2].equals("required")) {
                    continue;
                }
                removals++;
                String label = d.getKey() + " " + k[0] + "/" + k[1];
                if (k[0].isEmpty() && k[1].equals("actaFormatVersion")) {
                    // No version key = the superseded pre-version formats: the format gate refuses it BY NAME
                    // (pre-existing contract, ActaTamperAdversarialTest and ChainAuditorAdversarialTest).
                    ActaRecord parsed = ActaJson.fromJson(removed(d.getValue(), k[0], k[1]));
                    if (ActaCanonical.formatRejectionReasonOrNull(parsed) == null) {
                        notRefused.add(label + " parsed and passed the format gate");
                    }
                    continue;
                }
                try {
                    ActaJson.fromJson(removed(d.getValue(), k[0], k[1]));
                    notRefused.add(label + " parsed");
                } catch (IllegalArgumentException e) {
                    if (!e.getMessage().startsWith(MISSING_CODE)) {
                        notRefused.add(label + " -> " + e.getMessage().substring(0, Math.min(90, e.getMessage().length())));
                    }
                }
            }
        }
        System.out.println("A2|required-removals=" + removals + "|not-refused-with-code=" + notRefused.size());
        assertTrue(removals >= 70, "anti-inert: only " + removals + " required keys reached");
        assertTrue(notRefused.isEmpty(), "fires: " + notRefused.size() + " of " + removals
                + " absent required keys were not refused with " + MISSING_CODE + ": " + notRefused);
    }

    @Test
    void controlAbsentOptionalKeysAndOlderVersionsAreNotRefusedForAMissingKey() throws Exception {
        int optional = 0;
        for (Map.Entry<String, ObjectNode> d : ActaParseHardeningFixtures.signedDocs().entrySet()) {
            List<String[]> keys = new ArrayList<>();
            presentKeys(ActaParseHardeningFixtures.schemaFile("fidez-acta.schema.json"), d.getValue(), "", keys);
            for (String[] k : keys) {
                if (k[2].equals("optional")) {
                    optional++;
                    assertNotMissingRefusal(removed(d.getValue(), k[0], k[1]), d.getKey() + " " + k[0] + "/" + k[1]);
                }
            }
        }
        assertTrue(optional >= 5, "does-not-fire control reached only " + optional + " optional keys");
        ObjectNode older = ActaParseHardeningFixtures.v5Payment();
        older.put("actaFormatVersion", "agent-notary-acta/v3");
        older.remove("actaSalt");
        older.remove("approvalFirstUse");
        assertNotMissingRefusal(older.toString(), "a v3-declared acta without v4-era keys (its frozen schema governs)");
    }

    private static void assertNotMissingRefusal(String json, String what) {
        try {
            ActaJson.fromJson(json);
        } catch (IllegalArgumentException e) {
            assertTrue(!e.getMessage().startsWith(MISSING_CODE), "does-not-fire: " + what + " -> " + e.getMessage());
        }
    }
}
