package com.agentnotary.core.verifier;

import java.util.List;

/** The bundle of six verdicts (ACTA-SPEC-v0.md section 4), in spec order. */
public record VerificationResult(List<Verdict> verdicts) {

    public boolean allPass() {
        return verdicts.stream().allMatch(Verdict::pass);
    }

    public List<String> failingRules() {
        return verdicts.stream().filter(v -> !v.pass()).map(Verdict::rule).toList();
    }
}
