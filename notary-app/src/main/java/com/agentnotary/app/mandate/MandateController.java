package com.agentnotary.app.mandate;

import com.agentnotary.core.mandate.MandateRegistry;
import com.agentnotary.core.model.Mandate;
import com.agentnotary.core.model.MandateRequest;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/** Mandate registration and amendment (ACTA-SPEC-v0.md section 2). Immutable, versioned. */
@RestController
public class MandateController {

    private final MandateRegistry registry;

    public MandateController(MandateRegistry registry) {
        this.registry = registry;
    }

    @PostMapping("/api/mandates")
    @ResponseStatus(HttpStatus.CREATED)
    public Mandate register(@RequestBody MandateRequest request) {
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
        refuseIfPrincipalLooksLikePersonalData(request);
        try {
            return registry.amend(mandateId, request);
        } catch (java.util.NoSuchElementException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, e.getMessage());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    /** PRIVACY-DESIGN change C2 / ACTION A9, applied at REGISTRATION as well as at ingest: a principal id
     *  that is really an e-mail, an IBAN or a card number would otherwise be copied into the ledger
     *  account key of every acta that mandate ever governs. */
    private static void refuseIfPrincipalLooksLikePersonalData(MandateRequest request) {
        String reason = com.agentnotary.app.ingest.IdentifierPrivacyGuard
                .refusalReasonOrNull("principalId", request.principalId());
        if (reason != null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, reason);
        }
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
