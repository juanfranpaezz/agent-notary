package com.agentnotary.app.ingest;

import com.agentnotary.app.acta.ActaStore;
import com.agentnotary.core.acta.ActaRecord;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * Submits an action event, witness mode only (ACTA-SPEC-v0.md section 6): the caller already
 * performed (or observed) the action on the rail; this endpoint never blocks it, it only witnesses and
 * returns the signed acta — PASS or FAIL, the acta is emitted either way.
 */
@RestController
public class IngestController {

    private final ActaStore actaStore;

    public IngestController(ActaStore actaStore) {
        this.actaStore = actaStore;
    }

    @PostMapping("/api/actions")
    @ResponseStatus(HttpStatus.CREATED)
    public ActaRecord submit(@RequestBody ActionEventRequest request) {
        return actaStore.ingest(request);
    }
}
