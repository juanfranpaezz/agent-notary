package com.agentnotary.app.ingest;

import com.agentnotary.app.acta.ActaStore;
import com.agentnotary.app.auth.ApiKeyAuthFilter;
import com.agentnotary.core.mandate.MandateRegistry;
import com.agentnotary.core.acta.ActaRecord;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestAttribute;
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
    private final MandateRegistry mandateRegistry;

    public IngestController(ActaStore actaStore, MandateRegistry mandateRegistry) {
        this.actaStore = actaStore;
        this.mandateRegistry = mandateRegistry;
    }

    /**
     * FIX 1 of 2026-09-24: the request reached here only with a valid API key ({@code ApiKeyAuthFilter},
     * 401 otherwise). The principal of the mandate the action is witnessed under - the principal the acta
     * will carry - must be the key's; otherwise nothing is posted, signed or stored. ROUND 3 of 2026-09-24 (round-2
     * gate residual "existence oracle"): that refusal is the SAME {@code 404 MANDATE_NOT_FOUND}, byte for byte, as for
     * a mandate id that does not exist. It used to be {@code 403}, so the status told a key holder whether another
     * principal's mandate id existed, although every read hides that.
     *
     * <p>ROUND 2 of 2026-09-24 (gate AMEND-84 finding 3d): an action naming a mandate id that does not exist
     * is refused {@code 404 MANDATE_NOT_FOUND} over HTTP, before anything is signed or any clientActionRef is
     * reserved. It used to be witnessed (201, a FAIL acta) and to reserve its ref under that id; ids are
     * sequential, so another principal's key could pre-claim a ref on the NEXT mandate id and the rightful
     * owner's later action with that ref was refused 409. {@link ActaStore#ingest} called in-process still
     * witnesses an unknown id (its own tests pin that); only the HTTP entry point refuses it. A blank or
     * malformed mandate id is left to the store's own 400 refusals.
     */
    @PostMapping("/api/actions")
    @ResponseStatus(HttpStatus.CREATED)
    public ActaRecord submit(@RequestBody ActionEventRequest request,
                             @RequestAttribute(ApiKeyAuthFilter.AUTHENTICATED_PRINCIPAL) String principal) {
        if (request != null && request.mandateId() != null) {
            if (isWellFormedAndPresent(request.mandateId()) && mandateRegistry.latest(request.mandateId()).isEmpty()) {
                throw mandateNotFound();
            }
            boolean anotherPrincipals = mandateRegistry.findVersion(request.mandateId(), request.mandateVersion())
                    .filter(m -> !java.util.Objects.equals(principal, m.principalId())).isPresent()
                    || mandateRegistry.latest(request.mandateId())
                    .filter(m -> !java.util.Objects.equals(principal, m.principalId())).isPresent();
            if (anotherPrincipals) {
                throw mandateNotFound();
            }
        }
        return actaStore.ingest(request);
    }

    /** Refusal code: the action names a mandate id no mandate is registered under, or one registered under
     *  another principal (HTTP 404 either way, identical body). */
    public static final String MANDATE_NOT_FOUND = "MANDATE_NOT_FOUND";

    /** The one refusal for "unknown" and "not yours": built in one place so the two can never drift apart. */
    private static IngestRefusedException mandateNotFound() {
        return new IngestRefusedException(MANDATE_NOT_FOUND, MANDATE_NOT_FOUND + ": no mandate with this id "
                + "is registered. Register the mandate first. Nothing was posted, signed or stored, and no "
                + "clientActionRef was reserved.", 404);
    }

    /** Non-blank and well-formed UTF-16 (no unpaired surrogate): anything else is the store's 400 to give. */
    private static boolean isWellFormedAndPresent(String s) {
        if (s.isBlank()) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= s.length() || !Character.isLowSurrogate(s.charAt(i + 1))) {
                    return false;
                }
                i++;
            } else if (Character.isLowSurrogate(c)) {
                return false;
            }
        }
        return true;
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
