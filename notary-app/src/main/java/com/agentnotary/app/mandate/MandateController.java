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
        return registry.register(request);
    }

    @PostMapping("/api/mandates/{mandateId}/amend")
    public Mandate amend(@PathVariable String mandateId, @RequestBody MandateRequest request) {
        try {
            return registry.amend(mandateId, request);
        } catch (java.util.NoSuchElementException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, e.getMessage());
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
