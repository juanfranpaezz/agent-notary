package com.agentnotary.core.acta;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.Test;

/**
 * T-FZ-01 action A4 (verifier 2026-10-06): when {@code event.actionType} is "refusal" the acta must carry the
 * {@code refusal} object. Enforced at the format gate ({@link ActaCanonical#formatRejectionReasonOrNull}), so the
 * parse-level callers (ActaJson, the offline verifier, the chain auditor) all refuse it by the named reason
 * {@link ActaCanonical#REFUSAL_OBJECT_MISSING_CODE}. Both ways: the intact refusal and a payment pass the same gate.
 */
class ActaRefusalObjectRequiredTest {

    private static String reasonFor(ObjectNode doc) {
        return ActaCanonical.formatRejectionReasonOrNull(ActaJson.fromJson(doc.toString()));
    }

    @Test
    void aRefusalWithItsObjectRemovedIsRefusedByName() throws Exception {
        ObjectNode doc = ActaParseHardeningFixtures.v5Refusal();
        assertTrue(doc.has("refusal"), "precondition: the fixture is a refusal acta carrying its object");
        assertNull(reasonFor(doc), "does not fire: the intact refusal passes the gate");
        assertTrue(ActaParseHardeningFixtures.verifiesPass(doc.toString()), "does not fire: the intact refusal verifies");
        doc.remove("refusal");
        String reason = reasonFor(doc);
        assertNotNull(reason, "fires: the gate must refuse a refusal event that has no refusal object");
        assertTrue(reason.contains(ActaCanonical.REFUSAL_OBJECT_MISSING_CODE), reason);
        assertFalse(ActaParseHardeningFixtures.verifiesPass(doc.toString()), "fires: the acta must not verify");
    }

    @Test
    void anyActaWhoseEventIsARefusalNeedsTheObject_whateverItsFormat() throws Exception {
        for (ObjectNode doc : new ObjectNode[] {ActaParseHardeningFixtures.v5Payment(),
                ActaParseHardeningFixtures.v4RailApproval()}) {
            assertNull(reasonFor(doc), "does not fire: a payment has no refusal object and needs none");
            ((ObjectNode) doc.get("event")).put("actionType", "refusal");
            String reason = reasonFor(doc);
            assertNotNull(reason, "fires: an event typed refusal without the object");
            assertTrue(reason.contains(ActaCanonical.REFUSAL_OBJECT_MISSING_CODE), reason);
        }
    }
}
