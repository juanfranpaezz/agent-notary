package com.agentnotary.app.acta;

import com.agentnotary.core.acta.ActaRecord;
import com.agentnotary.core.chain.ChainAuditor;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/** Retrieval of actas (ACTA-SPEC-v0.md section 5) and a full-chain integrity audit. */
@RestController
public class ActaController {

    private final ActaStore actaStore;

    public ActaController(ActaStore actaStore) {
        this.actaStore = actaStore;
    }

    /** Returns exactly the JSON shape {@code acta-verify-cli} expects — save the body as {@code acta.json}. */
    @GetMapping("/api/actas/{actaId}")
    public ActaRecord get(@PathVariable String actaId) {
        return actaStore.find(actaId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "No acta " + actaId));
    }

    @GetMapping("/api/actas")
    public List<ActaRecord> all() {
        return actaStore.all();
    }

    /** Full-chain integrity audit (server-side, walks every stored acta) — see {@code ChainAuditor} javadoc
     *  for how this differs from the offline CLI's single-acta self-consistency check. */
    @GetMapping("/api/actas/audit-chain")
    public ChainAuditor.AuditResult auditChain() {
        return actaStore.auditChain();
    }
}
