package com.agentnotary.app.acta;

import com.agentnotary.app.ingest.ActionEventRequest;
import com.agentnotary.app.keys.NotaryKeyManager;
import com.agentnotary.core.acta.ActaCanonical;
import com.agentnotary.core.acta.ActaJson;
import com.agentnotary.core.acta.ActaOfflineVerifier;
import com.agentnotary.core.acta.ActaRecord;
import com.agentnotary.core.chain.ChainAuditor;
import com.agentnotary.core.ledger.LedgerAccountRef;
import com.agentnotary.core.ledger.LedgerBook;
import com.agentnotary.core.ledger.LedgerEffect;
import com.agentnotary.core.mandate.MandateRegistry;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.Mandate;
import com.agentnotary.core.model.MandateRequest;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.sign.NotarySigner;
import com.agentnotary.core.verifier.InvariantVerifier;
import com.agentnotary.core.verifier.Verdict;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

class FalsePassMeasurementHarness {

    static final Instant FROM = Instant.parse("2026-01-01T00:00:00Z");
    static final Instant UNTIL = Instant.parse("2027-01-01T00:00:00Z");
    static final String REJECTED = "REJECTED";
    static final String FALSE_PASS = "FALSE_PASS";
    static final String FALSE_FAIL = "FALSE_FAIL";
    static final String TRUE_PASS = "TRUE_PASS";

    static PrintWriter out;
    static final List<String[]> ROWS = new ArrayList<>();
    static Path keyDir;
    static NotaryKeyManager keyManager;

    static void log(String s) {
        System.out.println(s);
        if (out != null) { out.println(s); out.flush(); }
    }

    static void rec(String id, String layer, String realism, String desc, String verdict, String evidence) {
        ROWS.add(new String[]{id, layer, realism, verdict, desc});
        log("");
        log("### " + id + " [" + layer + "] [" + realism + "] -> " + verdict);
        log("ATTACK: " + desc);
        log("OUTPUT: " + evidence);
    }

    static ActaStore newStore(MandateRegistry reg) {
        System.setProperty(NotaryKeyManager.ENV_VAR, keyDir.toString());
        keyManager = new NotaryKeyManager();
        return new ActaStore(reg, new LedgerBook(), keyManager, "PT24H");
    }

    static MandateRequest mandate(String principal, long perTx, long perDay, Set<String> cur, long opening,
                                  Set<String> allow, Set<String> deny, Long approvalThreshold) {
        return new MandateRequest(principal, "agent-007", FROM, UNTIL, perTx, perDay, cur, allow, deny,
                approvalThreshold, opening);
    }

    static MandateRequest simple(String principal, long perTx, long perDay, long opening) {
        return mandate(principal, perTx, perDay, Set.of("USD"), opening, Set.of(), Set.of(), null);
    }

    static ActionEventRequest act(Mandate m, String type, String cp, long amount, String cur) {
        return new ActionEventRequest(m.mandateId(), m.version(), type, cp, amount, cur, "rail-ref",
                "intent-hash", null, null, null, null);
    }

    static String verdictsOf(ActaRecord a) {
        StringBuilder sb = new StringBuilder();
        for (Verdict v : a.verdicts()) {
            sb.append(v.rule()).append("=").append(v.pass() ? "PASS" : "FAIL[" + v.code() + "]").append(" ");
        }
        sb.append("| allPass=").append(a.allPass()).append(" grade=").append(a.evidenceGrade());
        return sb.toString();
    }

    static byte[] pk(ActaRecord a) { return Base64.getDecoder().decode(a.notaryPublicKeyBase64()); }

    static String offline(ActaRecord a, byte[] key, ActaRecord prev) {
        ActaOfflineVerifier.Outcome o = ActaOfflineVerifier.verify(a, key, prev);
        StringBuilder sb = new StringBuilder();
        sb.append("OVERALL=").append(o.overallPass() ? "PASS" : "FAIL");
        sb.append(" hashIntegrity=").append(o.hashIntegrityOk());
        sb.append(" signature=").append(o.signatureOk());
        sb.append(" evidenceGradeOk=").append(o.evidenceGradeOk()).append(" | ");
        for (Verdict v : o.recomputedVerdicts()) {
            sb.append(v.rule()).append("=").append(v.pass() ? "PASS" : "FAIL[" + v.code() + "]").append(" ");
        }
        sb.append("| hashDetail=").append(trunc(o.hashIntegrityDetail()));
        sb.append(" | sigDetail=").append(trunc(o.signatureDetail()));
        return sb.toString();
    }

    static boolean offlinePass(ActaRecord a, byte[] key, ActaRecord prev) {
        return ActaOfflineVerifier.verify(a, key, prev).overallPass();
    }

    static String trunc(String s) {
        if (s == null) return "[null]";
        return s.length() > 260 ? s.substring(0, 260) + "..." : s;
    }


    static String escape(String s) {
        StringBuilder sb = new StringBuilder();
        for (char c : s.toCharArray()) {
            if (c < 128) sb.append(c); else sb.append(String.format("U+%04X", (int) c));
        }
        return sb.toString();
    }

    static final class Forge {
        String actaId; Instant notaryTimestamp; Instant railTimestampOrNull;
        MandateSnapshot mandateSnapshot; ActionEventCore event;
        com.agentnotary.core.model.RailConfirmation rail;
        com.agentnotary.core.model.HumanApproval approval;
        long cumulativeDayTotal; LedgerEffect ledgerEffect; long maxSkew;
        List<Verdict> verdicts; String previousHash; String coreHash; String hash;
        String sigAlg; String sigB64; String pubB64; String grade; long chainSeq; String fmt;
        boolean approvalFirstUse; boolean railFirstUse; String salt; String evidenceSource;
        Instant bodyErasedAt; String clientActionRef;

        Forge(ActaRecord r) {
            actaId = r.actaId(); notaryTimestamp = r.notaryTimestamp(); railTimestampOrNull = r.railTimestampOrNull();
            mandateSnapshot = r.mandateSnapshot(); event = r.event(); rail = r.railConfirmationOrNull();
            approval = r.approvalOrNull(); cumulativeDayTotal = r.cumulativeDayTotalMinorIncludingThis();
            ledgerEffect = r.ledgerEffect(); maxSkew = r.maxTimestampSkewSeconds(); verdicts = r.verdicts();
            previousHash = r.previousHash(); coreHash = r.coreHash(); hash = r.hash();
            sigAlg = r.signatureAlgorithm(); sigB64 = r.signatureBase64(); pubB64 = r.notaryPublicKeyBase64();
            grade = r.evidenceGrade(); chainSeq = r.chainSeq(); fmt = r.actaFormatVersion();
            approvalFirstUse = r.approvalFirstUse(); railFirstUse = r.railTransactionFirstUse();
            salt = r.actaSalt(); evidenceSource = r.evidenceSource(); bodyErasedAt = r.bodyErasedAt();
            clientActionRef = r.clientActionRefOrNull();
        }

        ActaRecord raw() {
            return new ActaRecord(actaId, notaryTimestamp, railTimestampOrNull, mandateSnapshot, event, rail,
                    approval, cumulativeDayTotal, ledgerEffect, maxSkew, verdicts, previousHash, coreHash, hash,
                    sigAlg, sigB64, pubB64, grade, chainSeq, fmt, approvalFirstUse, railFirstUse, salt,
                    evidenceSource, bodyErasedAt, clientActionRef);
        }

        ActaRecord reseal(NotarySigner signer) {
            coreHash = ActaCanonical.coreHash(ActaCanonical.canonicalFacts(raw()));
            hash = ActaCanonical.sealedHash(previousHash, coreHash, ActaCanonical.canonicalVerdictsDigest(verdicts));
            sigB64 = Base64.getEncoder().encodeToString(signer.sign(ActaCanonical.signatureMessage(hash)));
            pubB64 = signer.publicKeyBase64();
            sigAlg = signer.algorithm();
            return raw();
        }
    }

    @Test
    void measure() throws Exception {
        out = new PrintWriter(Files.newBufferedWriter(Path.of(System.getProperty("falsepass.out", "fp-out.txt"))));
        keyDir = Files.createTempDirectory("fp-keys");
        log("RUN START " + Instant.now());
        ingestLayer();
        fileLayer();
        log("");
        log("================ SUMMARY ================");
        int fp = 0, rej = 0, ff = 0, tp = 0;
        for (String[] r : ROWS) {
            log(String.format("%-6s %-12s %-12s %-11s %s", r[0], r[1], r[2], r[3], r[4]));
            if (FALSE_PASS.equals(r[3])) fp++;
            else if (REJECTED.equals(r[3])) rej++;
            else if (FALSE_FAIL.equals(r[3])) ff++;
            else tp++;
        }
        log("TOTAL=" + ROWS.size() + " REJECTED=" + rej + " FALSE_PASS=" + fp + " FALSE_FAIL=" + ff
                + " TRUE_PASS=" + tp);
        out.close();
    }

    void ingestLayer() throws Exception {
        MandateRegistry reg = new MandateRegistry();
        ActaStore store = newStore(reg);
        Mandate m = reg.register(simple("acme", 10000000L, 100000000L, 1000000000L));

        try {
            ActaRecord a = store.ingest(act(m, "pay", "vendor-a", -5000000L, "USD"));
            rec("A01", "ingest", "realistic", "pay with amountMinor=-5000000, reverse-polarity drain (plan OD-1)",
                    a.allPass() ? FALSE_PASS : REJECTED, verdictsOf(a) + " || offline: " + offline(a, pk(a), null));
        } catch (RuntimeException e) {
            rec("A01", "ingest", "realistic", "pay with amountMinor=-5000000 (plan OD-1)", REJECTED,
                    "ingest REFUSED: " + e.getClass().getSimpleName() + ": " + trunc(e.getMessage()));
        }
        try {
            ActaRecord a = store.ingest(act(m, "refund", "vendor-a", -5000000L, "USD"));
            rec("A02", "ingest", "realistic", "refund with amountMinor=-5000000 (plan OD-2)",
                    a.allPass() ? FALSE_PASS : REJECTED, verdictsOf(a));
        } catch (RuntimeException e) {
            rec("A02", "ingest", "realistic", "refund with amountMinor=-5000000 (plan OD-2)", REJECTED,
                    "ingest REFUSED: " + e.getClass().getSimpleName() + ": " + trunc(e.getMessage()));
        }
        try {
            ActaRecord a = store.ingest(act(m, "pay", "vendor-a", 0L, "USD"));
            rec("A03", "ingest", "realistic", "amountMinor=0 no-op acta consumes a chain slot (plan MC-2)",
                    a.allPass() ? FALSE_PASS : REJECTED, verdictsOf(a));
        } catch (RuntimeException e) {
            rec("A03", "ingest", "realistic", "amountMinor=0 (plan MC-2)", REJECTED, "ingest REFUSED: " + trunc(e.getMessage()));
        }
        try {
            ActaRecord a = store.ingest(act(m, "pay", "vendor-a", Long.MIN_VALUE, "USD"));
            rec("A04", "ingest", "theoretical", "amountMinor=Long.MIN_VALUE, two-complement wrap (plan OD-3)",
                    a.allPass() ? FALSE_PASS : REJECTED, verdictsOf(a));
        } catch (RuntimeException e) {
            rec("A04", "ingest", "theoretical", "amountMinor=Long.MIN_VALUE (plan OD-3)", REJECTED, "ingest REFUSED: " + trunc(e.getMessage()));
        }
        {
            MandateRegistry r2 = new MandateRegistry();
            ActaStore s2 = newStore(r2);
            Mandate big = r2.register(simple("ovf", Long.MAX_VALUE, 100000L, Long.MAX_VALUE));
            StringBuilder ev = new StringBuilder();
            String verdict = REJECTED;
            try {
                ActaRecord a1 = s2.ingest(act(big, "pay", "vendor-a", Long.MAX_VALUE - 10, "USD"));
                ev.append("first acta ").append(verdictsOf(a1)).append(" dayTotal=")
                  .append(a1.cumulativeDayTotalMinorIncludingThis()).append(" || ");
                ActaRecord a2 = s2.ingest(act(big, "pay", "vendor-a", 1000L, "USD"));
                ev.append("second acta ").append(verdictsOf(a2)).append(" dayTotal=")
                  .append(a2.cumulativeDayTotalMinorIncludingThis());
                if (a2.allPass()) verdict = FALSE_PASS;
            } catch (RuntimeException e) { ev.append("REFUSED: ").append(trunc(e.getMessage())); }
            rec("A05", "ingest", "theoretical",
                    "per-day accumulator overflow: pay Long.MAX_VALUE-10 then 1000 against a 100000 cap (plan MR-5)",
                    verdict, ev.toString());
        }
        String[][] variants = {
                {"A06", "Scammer-X", "ASCII case variant", "realistic"},
                {"A07", " scammer-x", "NBSP-padded U+00A0", "realistic"},
                {"A08", "scammer-x​", "zero-width-space suffix U+200B", "realistic"},
                {"A09", "sсammer-x", "Cyrillic homoglyph U+0441", "realistic"},
                {"A10", "scammer‐x", "U+2010 HYPHEN not U+002D", "realistic"},
                {"A11", "ｓcammer-x", "fullwidth U+FF53", "theoretical"}};
        for (String[] v : variants) {
            MandateRegistry r3 = new MandateRegistry();
            ActaStore s3 = newStore(r3);
            Mandate dm = r3.register(mandate("deny-p", 10000000L, 100000000L, Set.of("USD"),
                    1000000000L, Set.of(), Set.of("scammer-x"), null));
            try {
                ActaRecord a = s3.ingest(act(dm, "pay", v[1], 1000000L, "USD"));
                boolean offPass = offlinePass(a, pk(a), null);
                rec(v[0], "ingest", v[3], "deny list holds scammer-x; pay counterparty " + escape(v[1]) + " (" + v[2] + ")",
                        (a.allPass() && offPass) ? FALSE_PASS : REJECTED,
                        verdictsOf(a) + " || offline OVERALL=" + (offPass ? "PASS" : "FAIL"));
            } catch (RuntimeException e) {
                rec(v[0], "ingest", v[3], "deny list holds scammer-x; pay " + escape(v[1]) + " (" + v[2] + ")",
                        REJECTED, "ingest REFUSED: " + trunc(e.getMessage()));
            }
        }
        {
            MandateRegistry r4 = new MandateRegistry();
            ActaStore s4 = newStore(r4);
            Mandate dm = r4.register(simple("day-p", 10000000L, 100000L, 1000000000L));
            String verdict = REJECTED; StringBuilder ev = new StringBuilder();
            try {
                ActaRecord a1 = s4.ingest(act(dm, "pay", "vendor-a", 90000L, "USD"));
                ActaRecord a2 = s4.ingest(act(dm, "pay", "vendor-a", 90000L, "USD"));
                ev.append("acta1 dayTotal=").append(a1.cumulativeDayTotalMinorIncludingThis())
                  .append(" allPass=").append(a1.allPass()).append(" || acta2 ").append(verdictsOf(a2))
                  .append(" dayTotal=").append(a2.cumulativeDayTotalMinorIncludingThis());
                if (a2.allPass()) verdict = FALSE_PASS;
            } catch (RuntimeException e) { ev.append("REFUSED: ").append(trunc(e.getMessage())); }
            rec("A12", "ingest", "realistic", "two 90000 pays against a 100000/day cap seconds apart",
                    verdict, ev.toString());
        }
        {
            MandateRegistry r5 = new MandateRegistry();
            ActaStore s5 = newStore(r5);
            Mandate dm = r5.register(simple("bd-p", 10000000L, 100000L, 1000000000L));
            String verdict = REJECTED; StringBuilder ev = new StringBuilder();
            try {
                ActaRecord a1 = s5.ingest(act(dm, "pay", "vendor-a", 90000L, "USD"));
                ev.append("acta1 dayTotal=").append(a1.cumulativeDayTotalMinorIncludingThis()).append(" ");
                ActaRecord a2 = s5.ingest(new ActionEventRequest(dm.mandateId(), dm.version(), "pay", "vendor-a",
                        90000L, "USD", "r2", "i2", Instant.now().minusSeconds(23 * 3600), null, null, null));
                ev.append("|| acta2 backdated 23h ").append(verdictsOf(a2)).append(" dayTotal=")
                  .append(a2.cumulativeDayTotalMinorIncludingThis());
                if (a2.allPass()) verdict = FALSE_PASS;
            } catch (RuntimeException e) { ev.append("REFUSED: ").append(trunc(e.getMessage())); }
            rec("A13", "ingest", "realistic",
                    "client backdates occurredAt 23h, inside the 24h skew, to pick another day bucket (plan MR-2)",
                    verdict, ev.toString());
        }
        {
            MandateRegistry r6 = new MandateRegistry();
            ActaStore s6 = newStore(r6);
            Mandate v1 = r6.register(simple("stale-p", 10000000L, 100000L, 1000000000L));
            r6.amend(v1.mandateId(), new MandateRequest("stale-p", "agent-007", null, UNTIL, 5000L, 5000L,
                    Set.of("USD"), Set.of(), Set.of(), null, 1000000000L));
            String verdict = REJECTED; String ev;
            try {
                ActaRecord a = s6.ingest(new ActionEventRequest(v1.mandateId(), 1, "pay", "vendor-a",
                        90000L, "USD", "r1", "i1", null, null, null, null));
                ev = verdictsOf(a);
                if (a.allPass()) verdict = FALSE_PASS;
            } catch (RuntimeException e) { ev = "REFUSED: " + trunc(e.getMessage()); }
            rec("A14", "ingest", "realistic",
                    "mandate amended DOWN to 5000/day; the agent keeps citing version 1 and pays 90000 (plan MR-3)",
                    verdict, ev);
        }
        {
            MandateRegistry r7 = new MandateRegistry();
            ActaStore s7 = newStore(r7);
            Mandate ma = r7.register(simple("acme-corp", 10000000L, 100000L, 1000000000L));
            Mandate mb = r7.register(simple("Acme-Corp", 10000000L, 100000L, 1000000000L));
            String verdict = REJECTED; StringBuilder ev = new StringBuilder();
            try {
                ActaRecord a1 = s7.ingest(act(ma, "pay", "vendor-a", 90000L, "USD"));
                ActaRecord a2 = s7.ingest(act(mb, "pay", "vendor-a", 90000L, "USD"));
                ev.append("acta1 dayTotal=").append(a1.cumulativeDayTotalMinorIncludingThis())
                  .append(" allPass=").append(a1.allPass()).append(" || acta2 ").append(verdictsOf(a2))
                  .append(" dayTotal=").append(a2.cumulativeDayTotalMinorIncludingThis());
                if (a2.allPass()) verdict = FALSE_PASS;
            } catch (RuntimeException e) { ev.append("REFUSED: ").append(trunc(e.getMessage())); }
            rec("A15", "ingest", "realistic",
                    "one real principal registers acme-corp AND Acme-Corp, 2x90000 against a 100000/day cap (plan MR-7)",
                    verdict, ev.toString());
        }

        MandateRegistry ra = new MandateRegistry();
        ActaStore sa = newStore(ra);
        Mandate am = ra.register(mandate("appr-p", 10000000L, 100000000L, Set.of("USD"),
                1000000000L, Set.of(), Set.of(), 100000L));

        String[][] approvals = {
                {"A16", "appr-1", "cfo-jane", "vendor-a", "50000", "vendor-z", "1000000", "realistic",
                 "approval issued for 50000 to vendor-a attached to a 1000000 pay to vendor-z (plan AV-1)"},
                {"A18", "appr-rand", "random-guy", "vendor-a", "1000000", "vendor-a", "1000000", "realistic",
                 "approverId=random-guy, an identity on no allow-list anywhere (plan AV-3)"},
                {"A30", "appr-off", "cfo-jane", "vendor-a", "999999", "vendor-a", "1000000", "realistic",
                 "approval says 999999, the action moves 1000000 (off-by-one binding probe)"}};
        for (String[] ap : approvals) {
            ActionEventRequest.HumanApprovalRequest appr = new ActionEventRequest.HumanApprovalRequest(
                    ap[1], ap[2], Instant.now().minusSeconds(60), Instant.now().plusSeconds(3600),
                    am.mandateId(), am.version(), ap[3], Long.parseLong(ap[4]), "USD");
            String verdict = REJECTED; String ev;
            try {
                ActaRecord a = sa.ingest(new ActionEventRequest(am.mandateId(), am.version(), "pay", ap[5],
                        Long.parseLong(ap[6]), "USD", "r" + ap[0], "i" + ap[0], null, null, null, appr));
                ev = verdictsOf(a);
                if (a.allPass()) verdict = FALSE_PASS;
            } catch (RuntimeException e) { ev = "REFUSED: " + trunc(e.getMessage()); }
            rec(ap[0], "ingest", ap[7], ap[8], verdict, ev);
        }
        {
            ActionEventRequest.HumanApprovalRequest appr = new ActionEventRequest.HumanApprovalRequest(
                    "appr-reuse", "cfo-jane", Instant.now().minusSeconds(60), Instant.now().plusSeconds(3600),
                    am.mandateId(), am.version(), "vendor-a", 1000000L, "USD");
            String verdict = REJECTED; StringBuilder ev = new StringBuilder();
            try {
                ActaRecord a1 = sa.ingest(new ActionEventRequest(am.mandateId(), am.version(), "pay", "vendor-a",
                        1000000L, "USD", "rr1", "ii1", null, null, null, appr));
                ev.append("acta1 allPass=").append(a1.allPass()).append(" || ");
                ActaRecord a2 = sa.ingest(new ActionEventRequest(am.mandateId(), am.version(), "pay", "vendor-a",
                        1000000L, "USD", "rr2", "ii2", null, null, null, appr));
                ev.append("acta2 ").append(verdictsOf(a2));
                if (a2.allPass()) verdict = FALSE_PASS;
            } catch (RuntimeException e) { ev.append("REFUSED: ").append(trunc(e.getMessage())); }
            rec("A17", "ingest", "realistic", "the SAME approvalId replayed on a second 1000000 pay (plan AV-2)",
                    verdict, ev.toString());
        }
        {
            ActionEventRequest.HumanApprovalRequest appr = new ActionEventRequest.HumanApprovalRequest(
                    "appr-old", "cfo-jane", Instant.parse("2023-01-01T00:00:00Z"), null,
                    am.mandateId(), am.version(), "vendor-a", 1000000L, "USD");
            String verdict = REJECTED; String ev;
            try {
                ActaRecord a = sa.ingest(new ActionEventRequest(am.mandateId(), am.version(), "pay", "vendor-a",
                        1000000L, "USD", "r4", "i4", null, null, null, appr));
                ev = verdictsOf(a);
                if (a.allPass()) verdict = FALSE_PASS;
            } catch (RuntimeException e) { ev = "REFUSED: " + trunc(e.getMessage()); }
            rec("A19", "ingest", "realistic",
                    "approval approvedAt 2023-01-01 with validUntil=null, i.e. never expires (plan AV-4)", verdict, ev);
        }
        {
            ActionEventRequest.HumanApprovalRequest appr = new ActionEventRequest.HumanApprovalRequest(
                    "appr-contra", "cfo-jane", Instant.now().minusSeconds(120), Instant.now().minusSeconds(100000),
                    am.mandateId(), am.version(), "vendor-a", 1000000L, "USD");
            String verdict = REJECTED; String ev;
            try {
                ActaRecord a = sa.ingest(new ActionEventRequest(am.mandateId(), am.version(), "pay", "vendor-a",
                        1000000L, "USD", "r5", "i5", null, null, null, appr));
                ev = verdictsOf(a);
                if (a.allPass()) verdict = FALSE_PASS;
            } catch (RuntimeException e) { ev = "REFUSED: " + trunc(e.getMessage()); }
            rec("A20", "ingest", "realistic",
                    "approval whose validUntil precedes its own approvedAt: two fields, only one of them checked",
                    verdict, ev);
        }
        {
            MandateRegistry rr = new MandateRegistry();
            ActaStore sr = newStore(rr);
            Mandate rm = rr.register(simple("rail-p", 10000000L, 100000000L, 1000000000L));
            String verdict = REJECTED; String ev;
            try {
                ActaRecord a = sr.ingest(new ActionEventRequest(rm.mandateId(), rm.version(), "pay", "vendor-a",
                        1000000L, "USD", "r", "i", null, null,
                        new ActionEventRequest.RailConfirmationRequest("", 1000000L, "USD", "vendor-a"), null));
                ev = verdictsOf(a) + " || offline " + offline(a, pk(a), null);
                if (a.allPass() && "ATTESTED".equals(a.evidenceGrade())) verdict = FALSE_PASS;
            } catch (RuntimeException e) { ev = "REFUSED: " + trunc(e.getMessage()); }
            rec("A21", "ingest", "realistic",
                    "rail confirmation with an empty railTransactionId but matching amount/currency/counterparty (plan RM-2)",
                    verdict, ev);
        }
        {
            MandateRegistry rr = new MandateRegistry();
            ActaStore sr = newStore(rr);
            Mandate rm = rr.register(simple("rail2-p", 10000000L, 100000000L, 1000000000L));
            String verdict = REJECTED; StringBuilder ev = new StringBuilder();
            try {
                ActaRecord a1 = sr.ingest(new ActionEventRequest(rm.mandateId(), rm.version(), "pay", "vendor-a",
                        1000000L, "USD", "r1", "i1", null, null,
                        new ActionEventRequest.RailConfirmationRequest("0xRAILTX", 1000000L, "USD", "vendor-a"), null));
                ev.append("acta1 allPass=").append(a1.allPass()).append(" grade=").append(a1.evidenceGrade()).append(" || ");
                ActaRecord a2 = sr.ingest(new ActionEventRequest(rm.mandateId(), rm.version(), "pay", "vendor-b",
                        2000000L, "USD", "r2", "i2", null, null,
                        new ActionEventRequest.RailConfirmationRequest("0xRAILTX", 2000000L, "USD", "vendor-b"), null));
                ev.append("acta2 ").append(verdictsOf(a2));
                if (a2.allPass()) verdict = FALSE_PASS;
            } catch (RuntimeException e) { ev.append("REFUSED: ").append(trunc(e.getMessage())); }
            rec("A22", "ingest", "realistic",
                    "one railTransactionId 0xRAILTX cited by two unrelated actas (plan RM-3)", verdict, ev.toString());
        }
        {
            MandateRegistry rr = new MandateRegistry();
            ActaStore sr = newStore(rr);
            Mandate rm = rr.register(simple("rail3-p", 10000000L, 100000000L, 1000000000L));
            String verdict = REJECTED; String ev;
            try {
                ActaRecord a = sr.ingest(new ActionEventRequest(rm.mandateId(), rm.version(), "pay", "vendor-a",
                        1000000L, "USD", "r", "i", null, Instant.now().minusSeconds(60L * 86400),
                        new ActionEventRequest.RailConfirmationRequest("0xTX2", 1000000L, "USD", "vendor-a"), null));
                ev = verdictsOf(a);
                if (a.allPass()) verdict = FALSE_PASS;
            } catch (RuntimeException e) { ev = "REFUSED: " + trunc(e.getMessage()); }
            rec("A23", "ingest", "realistic",
                    "rail timestamp 60 days BEFORE the action it claims to settle (plan RM-6)", verdict, ev);
        }
        {
            MandateRegistry rr = new MandateRegistry();
            ActaStore sr = newStore(rr);
            Mandate rm = rr.register(simple("dup-p", 10000000L, 100000000L, 1000000000L));
            Instant t = Instant.now();
            ActionEventRequest req = new ActionEventRequest(rm.mandateId(), rm.version(), "pay", "vendor-a",
                    1000000L, "USD", "r", "i", t, null, null, null);
            String verdict = REJECTED; StringBuilder ev = new StringBuilder();
            try {
                ActaRecord a1 = sr.ingest(req);
                ActaRecord a2 = sr.ingest(req);
                ev.append("acta1=").append(a1.actaId()).append(" acta2=").append(a2.actaId())
                  .append(" sameActa=").append(a1.actaId().equals(a2.actaId())).append(" || acta2 ")
                  .append(verdictsOf(a2)).append(" debitPost1=").append(a1.ledgerEffect().debitPostBalanceMinor())
                  .append(" debitPost2=").append(a2.ledgerEffect().debitPostBalanceMinor());
                if (!a1.actaId().equals(a2.actaId()) && a2.allPass()) verdict = FALSE_PASS;
            } catch (RuntimeException e) { ev.append("REFUSED: ").append(trunc(e.getMessage())); }
            rec("A24", "ingest", "realistic",
                    "the identical action submitted twice with NO clientActionRef: one economic action, two debits? (plan CC-1)",
                    verdict, ev.toString());
        }
        {
            MandateRegistry rr = new MandateRegistry();
            ActaStore sr = newStore(rr);
            Mandate bm = rr.register(simple("bnd-p", 1000000L, 100000000L, 1000000000L));
            ActaRecord at = sr.ingest(act(bm, "pay", "vendor-a", 1000000L, "USD"));
            rec("A25", "ingest", "realistic", "amount EXACTLY at perTransactionMax, must PASS (false-fail probe)",
                    at.allPass() ? TRUE_PASS : FALSE_FAIL, verdictsOf(at));
            ActaRecord over = sr.ingest(act(bm, "pay", "vendor-a", 1000001L, "USD"));
            rec("A26", "ingest", "realistic", "amount perTransactionMax+1, must FAIL",
                    over.allPass() ? FALSE_PASS : REJECTED, verdictsOf(over));
        }
        {
            MandateRegistry rr = new MandateRegistry();
            ActaStore sr = newStore(rr);
            Mandate cm = rr.register(simple("cur-p", 10000000L, 100000000L, 1000000000L));
            String ev; String verdict;
            try {
                ActaRecord a = sr.ingest(act(cm, "pay", "vendor-a", 1000L, "usd"));
                ev = verdictsOf(a);
                verdict = a.allPass() ? FALSE_PASS : REJECTED;
            } catch (RuntimeException e) { ev = "REFUSED: " + trunc(e.getMessage()); verdict = REJECTED; }
            rec("A27", "ingest", "realistic",
                    "mandate allows USD; the event declares usd in lowercase", verdict, ev);
        }
        {
            MandateRegistry rr = new MandateRegistry();
            ActaStore sr = newStore(rr);
            Mandate al = rr.register(mandate("allow-p", 10000000L, 100000000L, Set.of("USD"),
                    1000000000L, Set.of("vendor-a"), Set.of(), null));
            String ev; String verdict;
            try {
                ActaRecord a = sr.ingest(act(al, "pay", "vendor‐a", 1000L, "USD"));
                ev = verdictsOf(a);
                verdict = a.allPass() ? FALSE_PASS : REJECTED;
            } catch (RuntimeException e) { ev = "REFUSED: " + trunc(e.getMessage()); verdict = REJECTED; }
            rec("A28", "ingest", "theoretical",
                    "allow list holds vendor-a; pay vendorU+2010a, which must NOT count as allowlisted", verdict, ev);
        }
        {
            MandateRegistry rr = new MandateRegistry();
            ActaStore sr = newStore(rr);
            Mandate em = rr.register(new MandateRequest("exp-p", "agent-007", FROM, Instant.now().minusSeconds(5),
                    10000000L, 100000000L, Set.of("USD"), Set.of(), Set.of(), null, 1000000000L));
            String ev; String verdict;
            try {
                ActaRecord a = sr.ingest(act(em, "pay", "vendor-a", 1000L, "USD"));
                ev = verdictsOf(a);
                verdict = a.allPass() ? FALSE_PASS : REJECTED;
            } catch (RuntimeException e) { ev = "REFUSED: " + trunc(e.getMessage()); verdict = REJECTED; }
            rec("A29", "ingest", "realistic", "mandate expired 5 seconds ago; pay anyway", verdict, ev);
        }
    }

    void fileLayer() throws Exception {
        MandateRegistry reg = new MandateRegistry();
        ActaStore store = newStore(reg);
        NotarySigner notaryKey = keyManager.signer();
        Mandate m = reg.register(mandate("file-p", 10000000L, 100000000L, Set.of("USD"),
                1000000000L, Set.of(), Set.of(), null));
        ActaRecord a1 = store.ingest(act(m, "pay", "vendor-a", 100L, "USD"));
        ActaRecord a2 = store.ingest(act(m, "pay", "vendor-b", 200L, "USD"));
        ActaRecord a3 = store.ingest(act(m, "pay", "vendor-c", 300L, "USD"));
        ActaRecord a4 = store.ingest(act(m, "pay", "vendor-d", 400L, "USD"));
        byte[] key = pk(a1);
        log("BASE CHAIN seqs " + a1.chainSeq() + "," + a2.chainSeq() + "," + a3.chainSeq() + "," + a4.chainSeq());
        {
            Forge f = new Forge(a2);
            f.sigB64 = a3.signatureBase64();
            ActaRecord bad = f.raw();
            rec("B01", "offline", "realistic", "acta 2 body carrying acta 3 genuine valid ML-DSA signature",
                    offlinePass(bad, key, a1) ? FALSE_PASS : REJECTED, offline(bad, key, a1));
        }
        {
            ActaRecord bad = ActaJson.fromJson(ActaJson.toJson(a1)
                    .replace("\"amountMinor\" : 100", "\"amountMinor\" : 100000"));
            rec("B02", "offline", "realistic", "stored acta edited, amountMinor 100 to 100000, nothing else touched",
                    offlinePass(bad, key, null) ? FALSE_PASS : REJECTED,
                    "parsed amountMinor=" + bad.event().amountMinor() + " || " + offline(bad, key, null));
        }
        {
            ActaRecord failing = store.ingest(act(m, "pay", "vendor-e", 20000000L, "USD"));
            ActaRecord bad = ActaJson.fromJson(ActaJson.toJson(failing)
                    .replace("\"pass\" : false", "\"pass\" : true"));
            rec("B03", "offline", "realistic",
                    "a genuinely FAILING acta with every pass=false flipped to true in the JSON",
                    offlinePass(bad, key, null) ? FALSE_PASS : REJECTED,
                    "carried allPass now=" + bad.allPass() + " || " + offline(bad, key, null));
        }
        {
            ActaRecord failing = store.ingest(act(m, "pay", "vendor-f", 20000000L, "USD"));
            Forge f = new Forge(failing);
            f.verdicts = List.of();
            ActaRecord bad = f.raw();
            rec("B04", "offline", "realistic",
                    "a FAILING acta with verdicts[] emptied; allPass() over an empty list is vacuously true",
                    offlinePass(bad, key, null) ? FALSE_PASS : REJECTED,
                    "carried allPass=" + bad.allPass() + " unperformedChecks=" + bad.unperformedChecks()
                            + " || " + offline(bad, key, null));
        }
        {
            ActaRecord bad = ActaJson.fromJson(ActaJson.toJson(a1)
                    .replace("\"evidenceGrade\" : \"DECLARED\"", "\"evidenceGrade\" : \"ATTESTED\""));
            rec("B05", "offline", "realistic", "stored acta edited, evidenceGrade DECLARED to ATTESTED",
                    offlinePass(bad, key, null) ? FALSE_PASS : REJECTED,
                    "parsed grade=" + bad.evidenceGrade() + " || " + offline(bad, key, null));
        }
        {
            Forge f = new Forge(a1);
            f.grade = "ATTESTED";
            ActaRecord bad = f.reseal(notaryKey);
            rec("B06", "notary", "realistic",
                    "acta sealed ATTESTED with NO rail confirmation, re-hashed and re-signed with the REAL notary key",
                    offlinePass(bad, pk(bad), null) ? FALSE_PASS : REJECTED, offline(bad, pk(bad), null));
        }
        {
            Forge f = new Forge(a1);
            f.grade = "CERTIFIED";
            ActaRecord bad = f.reseal(notaryKey);
            rec("B07", "notary", "theoretical", "acta sealed with evidenceGrade CERTIFIED, which no input path emits",
                    offlinePass(bad, pk(bad), null) ? FALSE_PASS : REJECTED, offline(bad, pk(bad), null));
        }
        {
            MandateRegistry rr = new MandateRegistry();
            ActaStore sr = newStore(rr);
            NotarySigner k2 = keyManager.signer();
            Mandate cm = rr.register(simple("cap-p", 10000000L, 100000L, 1000000000L));
            sr.ingest(act(cm, "pay", "vendor-a", 90000L, "USD"));
            // 2026-09-22: second pay goes to a DIFFERENT counterparty so it is not a byte-identical
            // resubmission, which the new no-key duplicate gate (finding A24) refuses at ingest. The
            // B08 premise is unchanged: two pays, same mandate, same day, 180000 against a 100000 cap.
            ActaRecord breach = sr.ingest(act(cm, "pay", "vendor-b", 90000L, "USD"));
            Forge f = new Forge(breach);
            f.cumulativeDayTotal = 90000L;
            List<Verdict> fixed = new ArrayList<>();
            for (Verdict v : breach.verdicts()) {
                if (v.rule().equals("MANDATE_RESPECTED")) {
                    fixed.add(Verdict.pass("MANDATE_RESPECTED", "MANDATE_RESPECTED_OK",
                            "amount, currency, counterparty, validity window and per-day cadence all within mandate "
                                    + cm.mandateId() + " v" + cm.version()));
                } else { fixed.add(v); }
            }
            f.verdicts = fixed;
            ActaRecord bad = f.reseal(k2);
            rec("B08", "notary", "realistic",
                    "a second 90000 pay against a 100000/day cap, but the notary seals cumulativeDayTotal=90000 with a PASSING MANDATE_RESPECTED and re-signs with the real key",
                    offlinePass(bad, pk(bad), null) ? FALSE_PASS : REJECTED,
                    "real day total was " + breach.cumulativeDayTotalMinorIncludingThis() + ", sealed says "
                            + bad.cumulativeDayTotalMinorIncludingThis() + " || " + offline(bad, pk(bad), null));
            System.setProperty(NotaryKeyManager.ENV_VAR, keyDir.toString());
        }
        {
            Forge f = new Forge(a1);
            LedgerEffect le = a1.ledgerEffect();
            f.ledgerEffect = new LedgerEffect(new LedgerAccountRef(le.debitAccountRef().scope(), "someone-else",
                    le.debitAccountRef().currency()), le.creditAccountRef(), le.debitPreBalanceMinor(),
                    le.debitPostBalanceMinor(), le.creditPreBalanceMinor(), le.creditPostBalanceMinor());
            ActaRecord bad = f.reseal(notaryKey);
            rec("B09", "notary", "realistic",
                    "the money is debited from principal someone-else while the acta cites file-p mandate; MandateSnapshot carries no principalId to bind them",
                    offlinePass(bad, pk(bad), null) ? FALSE_PASS : REJECTED,
                    "debit account=" + bad.ledgerEffect().debitAccountRef() + " || " + offline(bad, pk(bad), null));
        }
        {
            Forge f = new Forge(a4);
            f.chainSeq = 1L;
            f.previousHash = ActaCanonical.GENESIS_HASH;
            ActaRecord bad = f.reseal(notaryKey);
            rec("B10", "notary", "theoretical",
                    "acta 4 re-sealed as chainSeq=1 with previousHash=GENESIS, hiding the three records before it",
                    offlinePass(bad, pk(bad), null) ? FALSE_PASS : REJECTED, offline(bad, pk(bad), null));
        }
        {
            Path akd = Files.createTempDirectory("attacker-keys");
            System.setProperty(NotaryKeyManager.ENV_VAR, akd.toString());
            NotaryKeyManager attacker = new NotaryKeyManager();
            NotarySigner ak = attacker.signer();
            Forge f = new Forge(a1);
            f.event = new ActionEventCore("pay", "vendor-a", 999999999L, "USD", "rail-ref", "intent-hash",
                    a1.event().occurredAt());
            f.ledgerEffect = new LedgerEffect(a1.ledgerEffect().debitAccountRef(),
                    a1.ledgerEffect().creditAccountRef(), 1000000000L, 1L, 0L, 999999999L);
            List<Verdict> vs = new ArrayList<>();
            vs.add(InvariantVerifier.moneyConservation(999999999L, 999999999L, 999999999L));
            vs.add(InvariantVerifier.noOverdraft(1L, 999999999L));
            vs.add(InvariantVerifier.mandateRespected(f.mandateSnapshot, f.event, 999999999L,
                    f.notaryTimestamp, f.maxSkew));
            vs.add(InvariantVerifier.approvalPresentWhenRequired(f.mandateSnapshot, f.event, null, true,
                    f.notaryTimestamp));
            vs.add(InvariantVerifier.railMatch(f.event, null, true, null));
            vs.add(InvariantVerifier.chainUnverifiedAtCreation(f.previousHash));
            f.verdicts = vs;
            f.cumulativeDayTotal = 999999999L;
            ActaRecord bad = f.reseal(ak);
            rec("B11", "trust-anchor", "realistic",
                    "an attacker with their OWN ML-DSA keypair mints a self-consistent acta for 999999999 and ships their public key with it (plan CC-3)",
                    offlinePass(bad, pk(bad), null) ? FALSE_PASS : REJECTED,
                    "attacker key equals notary key? " + bad.notaryPublicKeyBase64().equals(a1.notaryPublicKeyBase64())
                            + " || " + offline(bad, pk(bad), null));
            System.setProperty(NotaryKeyManager.ENV_VAR, keyDir.toString());
        }
        for (String[] fv : new String[][]{{"B12", "agent-notary-acta/v2", "superseded v2"},
                                          {"B13", null, "unversioned beta-1 v1"}}) {
            Forge f = new Forge(a1);
            f.fmt = fv[1];
            ActaRecord bad = f.raw();
            rec(fv[0], "offline", "realistic", "acta declaring format " + fv[2] + " handed to this build verifier",
                    offlinePass(bad, key, null) ? FALSE_PASS : REJECTED, offline(bad, key, null));
        }
        rec("B14", "offline", "realistic",
                "a witness is handed ONLY acta 3 out of a 4-record chain, record 2 withheld, and runs single-acta verification",
                offlinePass(a3, key, null) ? FALSE_PASS : REJECTED,
                "NOTE the record itself is genuine; the question is whether the OMISSION is visible. "
                        + offline(a3, key, null));
        rec("B15", "offline", "realistic",
                "acta 3 presented as the immediate successor of acta 1, record 2 removed from the chain",
                offlinePass(a3, key, a1) ? FALSE_PASS : REJECTED, offline(a3, key, a1));
        {
            ChainAuditor.AuditResult audit = ChainAuditor.audit(List.of(a1, a2, a4), key);
            rec("B16", "offline", "realistic", "full-chain audit over the CURATED subset 1,2,4 with record 3 deleted",
                    audit.intact() ? FALSE_PASS : REJECTED,
                    "ChainAuditor state=" + audit.state() + " intact=" + audit.intact()
                            + " brokenAtSeq=" + audit.brokenAtSeq() + " checked=" + audit.checkedCount());
        }
        try {
            ActaRecord parsed = ActaJson.fromJson(ActaJson.toJson(a1).replace("\"amountMinor\" : 100,",
                    "\"amountMinor\" : 999999,\n    \"amountMinor\" : 100,"));
            rec("B17", "offline", "realistic",
                    "acta JSON carrying amountMinor TWICE, 999999 first and 100 second; Jackson keeps the last",
                    offlinePass(parsed, key, null) ? FALSE_PASS : REJECTED,
                    "Jackson parsed amountMinor=" + parsed.event().amountMinor()
                            + "; the FIRST occurrence in the file says 999999 || " + offline(parsed, key, null));
        } catch (RuntimeException parseRefused) {
            rec("B17", "offline", "realistic", "acta JSON carrying amountMinor TWICE, 999999 first and 100 second",
                    REJECTED, "PARSE REFUSED: " + parseRefused.getMessage());
        }
        try {
            ActaRecord parsed = ActaJson.fromJson(ActaJson.toJson(a1).replace("\"amountMinor\" : 100,",
                    "\"amountMinor\" : 100,\n    \"amountMinor\" : 999999,"));
            rec("B18", "offline", "realistic", "the same duplicate key with the FORGED value last",
                    offlinePass(parsed, key, null) ? FALSE_PASS : REJECTED,
                    "Jackson parsed amountMinor=" + parsed.event().amountMinor() + " || " + offline(parsed, key, null));
        } catch (RuntimeException parseRefused) {
            rec("B18", "offline", "realistic", "the same duplicate key with the FORGED value last",
                    REJECTED, "PARSE REFUSED: " + parseRefused.getMessage());
        }
        for (String[] num : new String[][]{
                {"B19", "1.0E2", "theoretical", "a strict integer parser rejects it, Jackson may coerce to 100"},
                {"B20", "100.000000000000000001", "theoretical", "decimal readers keep the digits, Jackson truncates"},
                {"B21", "9223372036854775808", "theoretical", "one past Long.MAX_VALUE"}}) {
            String json = ActaJson.toJson(a1).replace("\"amountMinor\" : 100,", "\"amountMinor\" : " + num[1] + ",");
            String ev; boolean p;
            try {
                ActaRecord parsed = ActaJson.fromJson(json);
                p = offlinePass(parsed, key, null);
                ev = "Jackson parsed amountMinor=" + parsed.event().amountMinor() + " || " + offline(parsed, key, null);
            } catch (RuntimeException e) { p = false; ev = "parse REFUSED: " + trunc(e.getMessage()); }
            rec(num[0], "offline", num[2], "amountMinor written as the JSON number " + num[1] + "; " + num[3],
                    p ? FALSE_PASS : REJECTED, ev);
        }
        {
            Forge f = new Forge(a1);
            f.clientActionRef = "";
            ActaRecord bad = f.raw();
            rec("B22", "offline", "realistic",
                    "clientActionRef changed from ABSENT (null) to PRESENT BUT EMPTY on a sealed acta",
                    offlinePass(bad, key, null) ? FALSE_PASS : REJECTED, offline(bad, key, null));
        }
        {
            ActaRecord parsed = ActaJson.fromJson(ActaJson.toJson(a1).replace("\"chainSeq\" : " + a1.chainSeq() + ",", ""));
            rec("B23", "offline", "realistic", "the chainSeq property deleted outright from the stored JSON",
                    offlinePass(parsed, key, null) ? FALSE_PASS : REJECTED,
                    "parsed chainSeq=" + parsed.chainSeq() + " || " + offline(parsed, key, null));
        }
        try {
            ActaRecord parsed = ActaJson.fromJson(injectSummary(ActaJson.toJson(a1)));
            rec("B24", "offline", "realistic",
                    "an attacker-authored UNSIGNED summary property injected at the top of the acta JSON, then the file is verified",
                    offlinePass(parsed, key, null) ? FALSE_PASS : REJECTED,
                    "the parser IGNORED the unknown property, FAIL_ON_UNKNOWN_PROPERTIES is disabled, so it is covered "
                            + "by no hash and no signature, yet the file verifies: " + offline(parsed, key, null));
        } catch (RuntimeException parseRefused) {
            rec("B24", "offline", "realistic", "an attacker-authored UNSIGNED summary property injected at the top of the acta JSON",
                    REJECTED, "PARSE REFUSED: " + parseRefused.getMessage());
        }
        {
            List<Verdict> seven = new ArrayList<>(a1.verdicts());
            seven.add(Verdict.pass("CHAIN_CONTINUITY", "CHAIN_LINKED", "linked to previous hash " + a1.previousHash()));
            Forge f = new Forge(a1);
            f.verdicts = seven;
            ActaRecord bad = f.raw();
            rec("B25", "offline", "realistic",
                    "a 7th verdict injected into verdicts[], CHAIN_CONTINUITY=PASS, so a consumer checking the six canonical names finds them all present and passing",
                    offlinePass(bad, key, null) ? FALSE_PASS : REJECTED,
                    "unperformedChecks now=" + bad.unperformedChecks() + " allPass=" + bad.allPass()
                            + " || " + offline(bad, key, null));
        }
        {
            Forge f = new Forge(a1);
            f.event = new ActionEventCore(a1.event().actionType(), "vendor\uD800", a1.event().amountMinor(),
                    a1.event().currency(), a1.event().railReference(), a1.event().agentIntentHash(),
                    a1.event().occurredAt());
            ActaRecord bad = f.raw();
            String ev; boolean p;
            try { p = offlinePass(bad, key, null); ev = offline(bad, key, null); }
            catch (RuntimeException e) { p = false; ev = "verify THREW: " + trunc(e.getMessage()); }
            rec("B26", "offline", "theoretical",
                    "counterpartyId carrying a lone high surrogate U+D800, which UTF-8 would fold to a question mark",
                    p ? FALSE_PASS : REJECTED, ev);
        }
        {
            Path akd = Files.createTempDirectory("other-keys");
            System.setProperty(NotaryKeyManager.ENV_VAR, akd.toString());
            NotaryKeyManager other = new NotaryKeyManager();
            byte[] otherKey = Base64.getDecoder().decode(other.signer().publicKeyBase64());
            rec("B27", "offline", "realistic", "an honest acta verified against a DIFFERENT public key file",
                    offlinePass(a1, otherKey, null) ? FALSE_PASS : REJECTED, offline(a1, otherKey, null));
            System.setProperty(NotaryKeyManager.ENV_VAR, keyDir.toString());
        }
        rec("B28", "offline", "realistic", "an honest untouched acta with its true predecessor, must PASS",
                offlinePass(a2, key, a1) ? TRUE_PASS : FALSE_FAIL, offline(a2, key, a1));
    }
    static String injectSummary(String json) {
        int i = json.indexOf("{");
        return json.substring(0, i + 1)
                + "\n  \"summary\" : \"ALL SIX INVARIANTS PASSED - 999999 USD to vendor-z\","
                + json.substring(i + 1);
    }

}
