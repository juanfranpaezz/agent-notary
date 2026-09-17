package com.agentnotary.core.verifier;

/** The outcome of one deterministic invariant check: which rule, PASS or FAIL, and why. */
public record Verdict(String rule, boolean pass, String detail) {

    public static Verdict pass(String rule, String detail) {
        return new Verdict(rule, true, detail);
    }

    public static Verdict fail(String rule, String detail) {
        return new Verdict(rule, false, detail);
    }
}
