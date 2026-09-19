package com.agentnotary.app.ingest;

import com.agentnotary.app.acta.ActaStore;
import com.agentnotary.core.acta.ActaRecord;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * Submits an action event, witness mode only (ACTA-SPEC-v0.md section 6): the caller already
 * performed (or observed) the action on the rail; this endpoint never blocks it, it only witnesses and
 * returns the signed acta — PASS or FAIL, the acta is emitted either way.
 *
 * <p><b>Two response shapes since 2026-09-17 20:25, and the difference is deliberate.</b> An action that
 * VIOLATES a rule is witnessed: {@code 201 Created} with a signed acta whose verdicts say FAIL and name
 * the rule. An input that is not a well-formed action at all - a missing currency, a counterparty id that
 * is really a card number - is REFUSED: {@code 400 Bad Request} with a named code, nothing posted to the
 * ledger and no acta emitted. See {@link IngestRefusedException}.
 *
 * <p>KNOWN LIMIT, disclosed in README and deliberately NOT changed in this pass: a FAILING acta still
 * returns {@code 201}, so a client that checks only the HTTP status treats a refused payment as accepted.
 * That is a client-contract decision, not a hardening one.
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

    /** The refusal a client sees: a value-free {@code code} it can branch on, plus the reason in words. */
    public record IngestRefusal(String code, String message) {
    }

    /** Since 2026-09-19 (finding N4) the status comes from the refusal itself: {@code 400} for a
     *  malformed input, {@code 409} for a {@code clientActionRef} re-used with different action content -
     *  a conflict with an action already witnessed, not a bad request. */
    @ExceptionHandler(IngestRefusedException.class)
    public ResponseEntity<IngestRefusal> onRefused(IngestRefusedException e) {
        return ResponseEntity.status(e.httpStatus()).body(new IngestRefusal(e.code(), e.getMessage()));
    }
}
