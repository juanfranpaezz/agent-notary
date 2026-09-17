package com.agentnotary.app;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Agent Notary — Phase 0 beta 1. A deterministic, no-model witness for AI-agent money movements
 * (ACTA-SPEC-v0.md). Witness mode only: mandate registration, action ingest, double-entry ledger,
 * six invariants, hash chain, ML-DSA signing, acta retrieval.
 */
@SpringBootApplication
public class NotaryApplication {

    public static void main(String[] args) {
        SpringApplication.run(NotaryApplication.class, args);
    }
}
