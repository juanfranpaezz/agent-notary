package com.agentnotary.app.ingest;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.agentnotary.app.acta.ActaStore;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;

/**
 * Finding N4 (2026-09-17 21:45 verification), the HTTP half: a {@code clientActionRef} re-used with
 * different content is answered {@code 409 Conflict}, while every other refusal keeps its {@code 400}.
 * Both branches of the mapping are exercised, so the status cannot be pinned to one value.
 */
class IngestRefusalHttpStatusTest {

    private static final IngestController CONTROLLER = new IngestController(null, null);

    @Test
    void aReusedClientActionRef_isAnswered409() {
        IngestRefusedException e = new IngestRefusedException(ActaStore.CLIENT_ACTION_REF_REUSED,
                "CLIENT_ACTION_REF_REUSED: test", ActaStore.CLIENT_ACTION_REF_REUSED_HTTP_STATUS);

        ResponseEntity<IngestController.IngestRefusal> response = CONTROLLER.onRefused(e);

        assertEquals(409, e.httpStatus());
        assertEquals(409, response.getStatusCode().value());
        assertEquals("CLIENT_ACTION_REF_REUSED", response.getBody().code());
    }

    @Test
    void everyOtherRefusal_isStill400() {
        IngestRefusedException missing = new IngestRefusedException("INGEST_FIELD_MISSING", "INGEST_FIELD_MISSING: test");
        IngestRefusedException malformed = new IngestRefusedException(ActaStore.INGEST_FIELD_MALFORMED,
                "INGEST_FIELD_MALFORMED: test");

        assertEquals(IngestRefusedException.DEFAULT_HTTP_STATUS, missing.httpStatus());
        assertEquals(400, CONTROLLER.onRefused(missing).getStatusCode().value());
        assertEquals(400, CONTROLLER.onRefused(malformed).getStatusCode().value());
        assertEquals("INGEST_FIELD_MISSING", CONTROLLER.onRefused(missing).getBody().code());
    }
}
