package com.agentnotary.app.acta;

import com.agentnotary.app.auth.ApiKeyAuthFilter;
import com.agentnotary.core.acta.ActaRecord;
import com.agentnotary.core.chain.ChainAuditor;
import com.agentnotary.core.mandate.MandateRegistry;
import com.agentnotary.core.model.Mandate;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestAttribute;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * Retrieval of actas (ACTA-SPEC-v0.md section 5) and a full-chain integrity audit.
 *
 * <p>ROUND 2 of 2026-09-24 (owner's third fix): every read here requires the caller's API key
 * ({@code ApiKeyAuthFilter}, 401 otherwise) and returns ONLY actas of the key's principal. An acta belongs to
 * a principal when its sealed mandate snapshot names that principal AND the registry still holds that
 * mandate id under that principal (so the {@code UNKNOWN} placeholder of an acta witnessed without a known
 * mandate belongs to nobody). Another principal's acta answers exactly like an id that does not exist
 * ({@code 404}, same reason text, no id echoed), never {@code 403}, so a read cannot confirm existence.
 */
@RestController
public class ActaController {

    /** One reason for "not yours" and "does not exist": the two must be indistinguishable. */
    static final String NO_SUCH_ACTA = "No such acta for this API key";

    private final ActaStore actaStore;
    private final MandateRegistry mandateRegistry;

    public ActaController(ActaStore actaStore, MandateRegistry mandateRegistry) {
        this.actaStore = actaStore;
        this.mandateRegistry = mandateRegistry;
    }

    /** Returns exactly the JSON shape {@code acta-verify-cli} expects — save the body as {@code acta.json}. */
    @GetMapping("/api/actas/{actaId}")
    public ActaRecord get(@PathVariable String actaId,
                          @RequestAttribute(ApiKeyAuthFilter.AUTHENTICATED_PRINCIPAL) String principal) {
        return actaStore.find(actaId)
                .filter(acta -> ownedBy(acta, principal))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, NO_SUCH_ACTA));
    }

    @GetMapping("/api/actas")
    public List<ActaRecord> all(@RequestAttribute(ApiKeyAuthFilter.AUTHENTICATED_PRINCIPAL) String principal) {
        return actaStore.all().stream().filter(acta -> ownedBy(acta, principal)).toList();
    }

    /** Full-chain integrity audit (server-side, walks every stored acta) — see {@code ChainAuditor} javadoc
     *  for how this differs from the offline CLI's single-acta self-consistency check. The verdict fields
     *  (state, intact, counts, sequence numbers) are the WHOLE chain's; the per-link list is cut to the
     *  caller's own actas, so a link's detail about another principal's acta is never returned. */
    @GetMapping("/api/actas/audit-chain")
    public ChainAuditor.AuditResult auditChain(
            @RequestAttribute(ApiKeyAuthFilter.AUTHENTICATED_PRINCIPAL) String principal) {
        ChainAuditor.AuditResult whole = actaStore.auditChain();
        Set<Long> ownSeqs = new HashSet<>();
        for (ActaRecord acta : actaStore.all()) {
            if (ownedBy(acta, principal)) {
                ownSeqs.add(acta.chainSeq());
            }
        }
        List<ChainAuditor.LinkResult> ownLinks = whole.links() == null ? List.of()
                : whole.links().stream().filter(link -> ownSeqs.contains(link.chainSeq())).toList();
        return new ChainAuditor.AuditResult(whole.state(), whole.intact(), whole.checkedCount(),
                whole.brokenAtSeq(), whole.expectedHeadSeq(), ownLinks);
    }

    private boolean ownedBy(ActaRecord acta, String principal) {
        if (principal == null || acta.mandateSnapshot() == null
                || !principal.equals(acta.mandateSnapshot().principalId())) {
            return false;
        }
        return mandateRegistry.latest(acta.mandateSnapshot().mandateId())
                .map(Mandate::principalId)
                .filter(principal::equals)
                .isPresent();
    }
}
