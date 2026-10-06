package com.agentnotary.core.acta;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Verifier 2026-10-06 action A3: a duplicated item in a list the acta schema marks uniqueItems (allowedCurrencies,
 * counterpartyAllowList, counterpartyDenyList, approverAllowList) collapsed into the parsed Set, so a signed acta
 * re-hashed clean and verified OVERALL PASS while the schema rejects the document and the file shows a list the
 * signature does not cover. The uniqueItems lists are READ FROM THE SCHEMA FILE here.
 */
class ActaJsonDuplicateListItemRefusalTest {

    private static final String DUPLICATE_ITEM_CODE = "ACTA_JSON_DUPLICATE_ITEM";

    static List<String> uniqueItemsLists() {
        List<String> out = new ArrayList<>();
        ActaParseHardeningFixtures.schemaFile("fidez-mandate-snapshot.schema.json").path("properties").fields()
                .forEachRemaining(f -> {
                    if (f.getValue().path("uniqueItems").asBoolean(false)) {
                        out.add(f.getKey());
                    }
                });
        return out;
    }

    @Test
    void aDuplicatedItemInAnyUniqueItemsListOfASignedActaIsRefusedAtParse() throws Exception {
        ObjectNode doc = ActaParseHardeningFixtures.v4RailApproval();
        assertTrue(ActaParseHardeningFixtures.verifiesPass(doc.toString()),
                "does-not-fire: the genuine v4 acta, every list with distinct items, verifies PASS");
        List<String> lists = uniqueItemsLists();
        assertTrue(lists.containsAll(List.of("allowedCurrencies", "counterpartyAllowList", "counterpartyDenyList",
                "approverAllowList")), "the schema walk found the uniqueItems lists: " + lists);
        for (String list : lists) {
            for (String where : List.of("appended", "prepended")) {
                ObjectNode copy = doc.deepCopy();
                ArrayNode items = (ArrayNode) copy.get("mandateSnapshot").get(list);
                assertTrue(items.size() >= 1, "precondition: " + list + " is non-empty in the genuine acta");
                if (where.equals("appended")) {
                    items.add(items.get(0).deepCopy());
                } else {
                    items.insert(0, items.get(items.size() - 1).deepCopy());
                }
                String json = copy.toString();
                IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> ActaJson.fromJson(json),
                        "fires: mandateSnapshot." + list + " with a duplicate " + where + " item must be refused");
                assertTrue(e.getMessage().startsWith(DUPLICATE_ITEM_CODE) && e.getMessage().contains(list),
                        list + " " + where + " -> " + e.getMessage());
            }
        }
    }
}
