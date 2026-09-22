package com.agentnotary.app.mandate;

import com.agentnotary.app.ingest.IngestController;
import com.agentnotary.app.ingest.IngestRefusedException;
import com.agentnotary.core.mandate.MandateRegistry;
import com.agentnotary.core.model.Mandate;
import com.agentnotary.core.model.MandateRequest;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * Mandate registration and amendment (ACTA-SPEC-v0.md section 2). Immutable, versioned.
 *
 * <p><b>FIXED 2026-09-20 (open-list item R3 of the 2026-09-19 verification, its rows 41 and 42).</b>
 * The two input refusals on this path threw a {@code ResponseStatusException}, whose reason Spring
 * hides by default ({@code server.error.include-message=never}), so the wire carried the bare
 * {@code {"timestamp","status","error","path"}} body and the refusal NAME - INGEST_FIELD_MALFORMED,
 * or the privacy code - never reached the client. They now throw the same
 * {@link IngestRefusedException} the action path uses, and {@link #onRefused} answers with the same
 * {@link IngestController.IngestRefusal} {@code {code, message}} body, so both endpoints refuse in
 * one shape. The 404 and the backdated-amendment 400 keep their {@code ResponseStatusException}:
 * they are not input refusals and have no code of their own.
 */
@RestController
public class MandateController {

    private final MandateRegistry registry;

    public MandateController(MandateRegistry registry) {
        this.registry = registry;
    }

    @PostMapping("/api/mandates")
    @ResponseStatus(HttpStatus.CREATED)
    public Mandate register(@RequestBody MandateRequest request) {
        refuseIfAnyStringIsMalformed(request);
        refuseIfPrincipalLooksLikePersonalData(request);
        return registry.register(request);
    }

    /**
     * @throws ResponseStatusException {@code 400} when the amendment is BACKDATED (open item O7). It has
     *         to be a 400 and not a 500: a backdated amendment is a client mistake with a named,
     *         actionable reason, and a 500 would tell an integrator the notary is broken. Before
     *         2026-09-17 20:25 a backdated amendment was silently ACCEPTED and produced two mandate
     *         versions valid at once.
     */
    @PostMapping("/api/mandates/{mandateId}/amend")
    public Mandate amend(@PathVariable String mandateId, @RequestBody MandateRequest request) {
        refuseIfAnyStringIsMalformed(request);
        refuseIfPrincipalLooksLikePersonalData(request);
        try {
            return registry.amend(mandateId, request);
        } catch (java.util.NoSuchElementException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, e.getMessage());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    /**
     * Finding N3 (2026-09-19), applied at REGISTRATION as well as at action ingest: every string a mandate
     * carries (principal, agent, each currency, each allow/deny entry) is copied into the signed facts of
     * every acta that mandate governs, and the canonical form now REFUSES a string that is not well-formed
     * UTF-16. Without this guard a mandate holding one unpaired surrogate would turn every action under
     * it into an HTTP 500 from inside the builder; with it the mistake is a {@code 400} with a name, at
     * the one request that made it.
     */
    static void refuseIfAnyStringIsMalformed(MandateRequest request) {
        refuseIfMalformed("principalId", request.principalId());
        refuseIfMalformed("agentId", request.agentId());
        refuseAnyMalformed("allowedCurrencies", request.allowedCurrencies());
        refuseAnyMalformed("counterpartyAllowList", request.counterpartyAllowList());
        refuseAnyMalformed("counterpartyDenyList", request.counterpartyDenyList());
    }

    private static void refuseAnyMalformed(String fieldName, java.util.Set<String> valuesOrNull) {
        if (valuesOrNull != null) {
            for (String v : valuesOrNull) {
                refuseIfMalformed(fieldName, v);
            }
        }
    }

    private static void refuseIfMalformed(String fieldName, String valueOrNull) {
        if (!com.agentnotary.core.acta.ActaCanonical.isWellFormedUtf16(valueOrNull)) {
            throw new IngestRefusedException(com.agentnotary.app.acta.ActaStore.INGEST_FIELD_MALFORMED,
                    "INGEST_FIELD_MALFORMED: " + fieldName + " contains an unpaired UTF-16 surrogate and is not a "
                            + "well-formed string; the canonical form refuses it ("
                            + com.agentnotary.core.acta.ActaCanonical.MALFORMED_STRING_CODE + "). Nothing was registered.");
        }
    }

    /** PRIVACY-DESIGN change C2 / ACTION A9, applied at REGISTRATION as well as at ingest: a principal id
     *  that is really an e-mail, an IBAN or a card number would otherwise be copied into the ledger
     *  account key of every acta that mandate ever governs. */
    private static void refuseIfPrincipalLooksLikePersonalData(MandateRequest request) {
        String reason = com.agentnotary.app.ingest.IdentifierPrivacyGuard
                .refusalReasonOrNull("principalId", request.principalId());
        if (reason != null) {
            throw new IngestRefusedException(
                    com.agentnotary.app.ingest.IdentifierPrivacyGuard.REFUSAL_CODE, reason);
        }
    }

    /** The refusal a client sees on THIS path, in the exact shape {@code /api/actions} uses: a
     *  value-free {@code code} it can branch on, plus the reason in words. A controller-local
     *  handler is required - {@code IngestController}'s handler only covers its own controller. */
    @ExceptionHandler(IngestRefusedException.class)
    public ResponseEntity<IngestController.IngestRefusal> onRefused(IngestRefusedException e) {
        return ResponseEntity.status(e.httpStatus())
                .body(new IngestController.IngestRefusal(e.code(), e.getMessage()));
    }

    @GetMapping("/api/mandates/{mandateId}")
    public Mandate latest(@PathVariable String mandateId) {
        return registry.latest(mandateId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "No mandate " + mandateId));
    }

    @GetMapping("/api/mandates/{mandateId}/versions/{version}")
    public Mandate version(@PathVariable String mandateId, @PathVariable int version) {
        return registry.findVersion(mandateId, version)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND,
                        "No mandate " + mandateId + " version " + version));
    }

    @GetMapping("/api/mandates/{mandateId}/versions")
    public List<Mandate> versions(@PathVariable String mandateId) {
        return registry.allVersions(mandateId);
    }
}
