package com.agentnotary.app.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.acta.ActaBuilder;
import com.agentnotary.core.acta.ActaCanonical;
import com.agentnotary.core.acta.ActaJson;
import com.agentnotary.core.acta.ActaOfflineVerifier;
import com.agentnotary.core.acta.ActaRecord;
import com.agentnotary.core.ledger.LedgerAccountRef;
import com.agentnotary.core.ledger.LedgerEffect;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.model.RefusalFacts;
import com.agentnotary.core.sign.BcMlDsaSigner;
import com.agentnotary.sdk.FidezSchemas;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import java.security.KeyPair;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

/**
 * T-FZ-01 round 2 (verifier 2026-10-12, defects D1 and D2): the verifier's own 64-row probe set, kept as a permanent
 * agreement test. Every row asserts, BOTH ways, that the schema verdict (FidezSchemas.violations over the deployed
 * exact-decimal parse) equals the Java verdict (ActaJson.fromJson, then the format gate), that the verdict is the one
 * expected, and that the refused side NAMES its reason: the schema with a violation at the planted field, Java with
 * ACTA_JSON_TYPE_MISMATCH (numbers) or ACTA_JSON_DATE_TIME_FORMAT (date-times). Nothing may throw or hang.
 *
 * <p>The 64 rows are the verifier's probe v1 (59 rows) without its 3 rows that planted a RAW control character inside a
 * JSON string (not JSON at all), plus its probe v2 (8 rows with the same characters escaped). D1 rows: hour 24 (two
 * fields) and second 60 (a non-leap day, and a leap day at +01:00): the schema refused them and Java accepted them, and
 * on a signed acta the respelled file verified PASS. D2 rows: 100e2147483647 and 1e-2147483648, where the schema side
 * threw instead of naming a reason. DECISION (round 2): second 60 is refused EVERYWHERE, including the genuine leap
 * second 2016-12-31T23:59:60Z (both sides accepted it before): Java reads :60 as :59, so a leap-second spelling is a
 * second spelling of a signed instant, and the notary never writes one.
 */
class ActaVerifierProbeSetAgreementTest {

    private static final ObjectMapper M = new ObjectMapper();
    private static final KeyPair KEYS = BcMlDsaSigner.generateKeyPair();
    private static final Instant NOW = Instant.parse("2026-10-05T18:00:00Z");
    private static final Instant OCC = Instant.parse("2026-10-05T17:59:00Z");
    private static final Instant FROM = Instant.parse("2026-10-01T00:00:00Z");
    private static final Instant UNTIL = Instant.parse("2026-12-31T00:00:00Z");
    private static final ExecutorService BOUNDED = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "probe-set-agreement");
        t.setDaemon(true);
        return t;
    });

    private static MandateSnapshot snap() {
        return new MandateSnapshot("m-vp", 1, "pr-vp", 1_000_000L, 5_000_000L, Set.of("USD"),
                Set.of(), Set.of(), null, Set.of(), FROM, UNTIL, Boolean.TRUE, 86_400L, 3_000_000L, 10, 8_000_000L,
                "America/Argentina/Buenos_Aires", 2_000_000L, "CALENDAR_MONTH", null);
    }

    private static ActaRecord paymentAt(Instant notaryTimestamp) {
        ActionEventCore e = new ActionEventCore("payment", "seller-vp", 70_000L, "USD", "rr-p", "in-p", OCC);
        LedgerEffect fx = new LedgerEffect(LedgerAccountRef.principal("pr-vp", "USD"),
                LedgerAccountRef.counterparty("seller-vp", "USD"), 5_000_000L, 4_930_000L, 0L, 70_000L);
        return ActaBuilder.build("acta-11111111-0000-4000-8000-0000000000a2", notaryTimestamp, null, snap(), e, null,
                null, 70_000L, fx, 86_400L, ActaCanonical.GENESIS_HASH, 1L, new BcMlDsaSigner(KEYS), true, true,
                "c3".repeat(32), ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, "proposal:vp:payment",
                Boolean.FALSE, 70_000L, 1, 70_000L, 70_000L, null);
    }

    private static ActaRecord refusal() {
        ActionEventCore e = new ActionEventCore(RefusalFacts.ACTION_TYPE, "seller-vp", 0L, "USD", "rr-r", "in-r", OCC);
        LedgerEffect none = new LedgerEffect(LedgerAccountRef.principal("pr-vp", "USD"),
                LedgerAccountRef.counterparty("seller-vp", "USD"), 5_000_000L, 5_000_000L, 0L, 0L);
        return ActaBuilder.build("acta-11111111-0000-4000-8000-0000000000b2", NOW, null, snap(), e, null, null,
                1_300_000L, none, 86_400L, ActaCanonical.GENESIS_HASH, 1L, new BcMlDsaSigner(KEYS), true, true,
                "d4".repeat(32), ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, "proposal:vp:refusal",
                Boolean.FALSE, 2_400_000L, 3, 3_900_000L, 2_500_000L,
                new RefusalFacts("DAILY_CAP_EXCEEDED", 1_300_000L, "USD", "ledger-ev-vp"));
    }

    /** One probe: plant {@code raw} (a JSON literal) at {@code pointer} and expect {@code expected} from both sides. */
    private record Row(String label, String doc, String pointer, String raw, String expected) { }

    private static String plant(ObjectNode doc, String pointer, String rawJsonLiteral) {
        ObjectNode d = doc.deepCopy();
        int cut = pointer.lastIndexOf('/');
        String parent = pointer.substring(0, cut);
        ObjectNode p = parent.isEmpty() ? d : (ObjectNode) d.at(parent);
        p.set(pointer.substring(cut + 1), TextNode.valueOf("@@PROBE_RAW@@"));
        return d.toString().replace("\"@@PROBE_RAW@@\"", rawJsonLiteral);
    }

    private static <T> T bounded(java.util.concurrent.Callable<T> task, T onTimeout) {
        Future<T> f = BOUNDED.submit(task);
        try {
            return f.get(10, TimeUnit.SECONDS);
        } catch (java.util.concurrent.TimeoutException e) {
            f.cancel(true);
            return onTimeout;
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** "ACCEPT", "REJECT [violations]", or "THREW class: message" (a throw is a defect, not a verdict). */
    private static String schemaVerdict(String json) {
        return bounded(() -> {
            try {
                List<String> v = FidezSchemas.violations(FidezSchemas.ACTA, json);
                return v.isEmpty() ? "ACCEPT" : "REJECT " + v;
            } catch (Throwable t) {
                return "THREW " + t.getClass().getName() + ": " + t.getMessage();
            }
        }, "HUNG");
    }

    /** "ACCEPT", "REJECT message" (parse or gate), "THREW ...", or "HUNG". */
    private static String javaVerdict(String json) {
        return bounded(() -> {
            ActaRecord r;
            try {
                r = ActaJson.fromJson(json);
            } catch (IllegalArgumentException e) {
                return "REJECT " + e.getMessage();
            } catch (Throwable t) {
                return "THREW " + t.getClass().getName() + ": " + t.getMessage();
            }
            String gate = ActaCanonical.formatRejectionReasonOrNull(r);
            return gate == null ? "ACCEPT" : "REJECT " + gate;
        }, "HUNG");
    }

    private static String json(String text) {
        try {
            return M.writeValueAsString(text);   // escapes control characters: every row is valid JSON
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static List<Row> rows() {
        List<Row> rows = new ArrayList<>();
        String sum = "/cumulativeDayTotalMinorIncludingThis";
        String[][] nums = {
            {"int64-max", "9223372036854775807", "ACCEPT"}, {"int64-max+1", "9223372036854775808", "REJECT"},
            {"int64-min", "-9223372036854775808", "ACCEPT"}, {"int64-min-1", "-9223372036854775809", "REJECT"},
            {"1e19", "1e19", "REJECT"}, {"1e-100000000", "1e-100000000", "REJECT"}, {"1E5", "1E5", "ACCEPT"},
            {"12.0", "12.0", "ACCEPT"}, {"0e-100000000", "0e-100000000", "ACCEPT"}, {"-0", "-0", "ACCEPT"},
            {"-0.0", "-0.0", "ACCEPT"}, {"max-as-exp", "9.223372036854775807e18", "ACCEPT"},
            {"max+tiny-fraction", "9223372036854775807.0000000001", "REJECT"},
            {"1e100000000", "1e100000000", "REJECT"},
            {"D2 100e2147483647", "100e2147483647", "REJECT"}, {"D2 1e-2147483648", "1e-2147483648", "REJECT"},
            {"1e2147483648", "1e2147483648", "REJECT"}, {"5e-1", "5e-1", "REJECT"}, {"1.5e1", "1.5e1", "ACCEPT"},
            {"15e-1", "15e-1", "REJECT"}, {"1e18", "1e18", "ACCEPT"}};
        for (String[] n : nums) {
            rows.add(new Row("num " + n[0], "payment", sum, n[1], n[2]));
        }
        rows.add(new Row("num int32-max", "payment", "/mandateSnapshot/version", "2147483647", "ACCEPT"));
        rows.add(new Row("num int32-max+1", "payment", "/mandateSnapshot/version", "2147483648", "REJECT"));
        rows.add(new Row("num int32 2.147483648e9", "payment", "/mandateSnapshot/version", "2.147483648e9", "REJECT"));
        rows.add(new Row("num chainSeq int64-max+1", "payment", "/chainSeq", "9223372036854775808", "REJECT"));
        rows.add(new Row("num attemptedAmountMinor 1e19", "refusal", "/refusal/attemptedAmountMinor", "1e19", "REJECT"));
        String base = "2026-10-05T18:00:00Z";
        String[][] dts = {
            {"T-separator(valid)", base, "ACCEPT"}, {"space-separator", "2026-10-05 18:00:00Z", "REJECT"},
            {"trailing-space", base + " ", "REJECT"}, {"leading-space", " " + base, "REJECT"},
            {"5-digit-year", "12026-10-05T18:00:00Z", "REJECT"}, {"lowercase-t", "2026-10-05t18:00:00Z", "ACCEPT"},
            {"lowercase-z", "2026-10-05T18:00:00z", "ACCEPT"}, {"plus-offset", "2026-10-05T19:00:00+01:00", "ACCEPT"},
            {"minus-00:00", "2026-10-05T18:00:00-00:00", "REJECT"}, {"plus-00:00", "2026-10-05T18:00:00+00:00", "ACCEPT"},
            {"leap-second-Z (decision: refused)", "2016-12-31T23:59:60Z", "REJECT"},
            {"D1 leap-second-offset", "2016-12-31T23:59:60+01:00", "REJECT"},
            {"D1 second-60-non-leap-day", "2026-10-05T23:59:60Z", "REJECT"},
            {"D1 hour-24", "2026-10-05T24:00:00Z", "REJECT"}, {"feb-30", "2026-02-30T18:00:00Z", "REJECT"},
            {"feb-29-nonleap", "2026-02-29T18:00:00Z", "REJECT"}, {"month-13", "2026-13-05T18:00:00Z", "REJECT"},
            {"10-fraction-digits", "2026-10-05T18:00:00.1234567890Z", "REJECT"},
            {"9-fraction-digits", "2026-10-05T18:00:00.123456789Z", "ACCEPT"},
            {"offset+24:00", "2026-10-05T18:00:00+24:00", "REJECT"}, {"offset+23:60", "2026-10-05T18:00:00+23:60", "REJECT"},
            {"offset+18:01", "2026-10-05T18:00:00+18:01", "REJECT"}, {"year-0000", "0000-01-01T00:00:00Z", "ACCEPT"},
            {"nbsp-trailing", base + " ", "REJECT"}, {"arabic-indic-digit", "٢026-10-05T18:00:00Z", "REJECT"},
            {"minute-60", "2026-10-05T18:60:00Z", "REJECT"}, {"no-offset", "2026-10-05T18:00:00", "REJECT"},
            {"trailing-tab-escaped", base + "\t", "REJECT"}, {"tab-separator-escaped", "2026-10-05\t18:00:00Z", "REJECT"},
            {"trailing-newline-escaped", base + "\n", "REJECT"}, {"leading-tab-escaped", "\t" + base, "REJECT"},
            {"trailing-CR-escaped", base + "\r", "REJECT"}, {"trailing-vtab-escaped", base + "\u000b", "REJECT"},
            {"trailing-formfeed-escaped", base + "\f", "REJECT"}, {"trailing-NUL-escaped", base + "\u0000", "REJECT"}};
        for (String[] d : dts) {
            rows.add(new Row("dt " + d[0], "payment", "/notaryTimestamp", json(d[1]), d[2]));
        }
        rows.add(new Row("dt occurredAt space", "payment", "/event/occurredAt", json("2026-10-05 17:59:00Z"), "REJECT"));
        rows.add(new Row("dt occurredAt lowercase-t", "payment", "/event/occurredAt", json("2026-10-05t17:59:00Z"),
                "ACCEPT"));
        rows.add(new Row("dt D1 occurredAt hour-24", "payment", "/event/occurredAt", json("2026-10-05T24:00:00Z"),
                "REJECT"));
        return rows;
    }

    @Test
    void theVerifiersSixtyFourRowProbeSetAgreesBothWaysWithNamedReasons() throws Exception {
        ObjectNode pay = (ObjectNode) M.readTree(ActaJson.toJson(paymentAt(NOW)));
        ObjectNode ref = (ObjectNode) M.readTree(ActaJson.toJson(refusal()));
        assertEquals("ACCEPT", schemaVerdict(pay.toString()), "precondition: the signed payment");
        assertEquals("ACCEPT", javaVerdict(pay.toString()), "precondition: the signed payment");
        assertEquals("ACCEPT", schemaVerdict(ref.toString()), "precondition: the signed refusal");
        assertEquals("ACCEPT", javaVerdict(ref.toString()), "precondition: the signed refusal");
        List<Row> rows = rows();
        assertEquals(64, rows.size(), "the verifier's probe set has 64 valid rows");
        List<String> failures = new ArrayList<>();
        int accepted = 0;
        int refused = 0;
        for (Row row : rows) {
            String json = plant(row.doc().equals("refusal") ? ref : pay, row.pointer(), row.raw());
            String schema = schemaVerdict(json);
            String java = javaVerdict(json);
            String schemaWord = schema.equals("ACCEPT") ? "ACCEPT" : schema.startsWith("REJECT ") ? "REJECT" : schema;
            String javaWord = java.equals("ACCEPT") ? "ACCEPT" : java.startsWith("REJECT ") ? "REJECT" : java;
            List<String> wrong = new ArrayList<>();
            if (!schemaWord.equals(javaWord)) {
                wrong.add("schema and Java disagree");
            }
            if (!schemaWord.equals(row.expected()) || !javaWord.equals(row.expected())) {
                wrong.add("expected " + row.expected());
            }
            if (row.expected().equals("REJECT")) {
                String at = "$" + row.pointer().replace('/', '.');
                if (!schema.contains(at + ":")) {
                    wrong.add("schema names no violation at " + at);
                }
                String code = row.pointer().endsWith("Timestamp") || row.pointer().endsWith("occurredAt")
                        ? ActaJson.DATE_TIME_FORMAT_CODE : ActaJson.TYPE_MISMATCH_CODE;
                if (!java.startsWith("REJECT " + code + ":")) {
                    wrong.add("Java does not name " + code);
                }
            }
            String schemaShown = schema.length() > 240 ? schema.substring(0, 240) + "..." : schema;
            String javaShown = java.length() > 120 ? java.substring(0, 120) + "..." : java;
            System.out.println("AGREE64|" + (wrong.isEmpty() ? "OK" : "FAIL " + wrong) + "|" + row.label() + "|"
                    + row.pointer() + " <- " + row.raw().replace("\n", "\\n") + "|schema=" + schemaShown.replace("\n", "\\n")
                    + "|java=" + javaShown.replace("\n", "\\n"));
            if (wrong.isEmpty()) {
                if (row.expected().equals("ACCEPT")) {
                    accepted++;
                } else {
                    refused++;
                }
            } else {
                failures.add(row.label() + " " + wrong + " schema=" + schemaShown + " java=" + javaShown);
            }
        }
        System.out.println("SUMMARY-AGREE64|rows=" + rows.size() + "|agree=" + (accepted + refused) + "|bothAccept="
                + accepted + "|bothRefuseNamed=" + refused + "|failures=" + failures.size());
        assertTrue(failures.isEmpty(), failures.size() + " of 64 rows fail: " + failures);
        assertTrue(accepted >= 15 && refused >= 40, "anti-inert: both outcomes reached, accept=" + accepted
                + " refuse=" + refused);
    }

    /** D1 on SIGNED actas: a same-instant respelling with hour 24 or second 60 verified PASS offline before. */
    @Test
    void signedSameInstantRespellingsWithHour24OrSecond60AreRefusedBeforeTheOfflineVerifier() throws Exception {
        String[][] cases = {
            {"2026-10-06T00:00:00Z", "2026-10-05T24:00:00Z", "REJECT"},
            {"2026-10-05T23:59:59Z", "2026-10-05T23:59:60Z", "REJECT"},
            {"2026-10-05T23:59:59Z", "2026-10-06T00:59:60+01:00", "REJECT"},
            {"2026-10-05T23:59:59Z", "2026-10-05T23:59:59Z", "PASS"},
            {"2026-10-05T23:59:59Z", "2026-10-06T00:59:59+01:00", "PASS"},
            {"2026-10-05T23:59:59Z", "2026-10-05t23:59:59z", "PASS"}};
        List<String> failures = new ArrayList<>();
        for (String[] c : cases) {
            ObjectNode doc = (ObjectNode) M.readTree(ActaJson.toJson(paymentAt(Instant.parse(c[0]))));
            String json = plant(doc, "/notaryTimestamp", json(c[1]));
            String schema = schemaVerdict(json);
            String verdict;
            try {
                ActaRecord r = ActaJson.fromJson(json);
                String gate = ActaCanonical.formatRejectionReasonOrNull(r);
                verdict = gate != null ? "GATE " + gate
                        : ActaOfflineVerifier.verify(r, KEYS.getPublic().getEncoded()).overallPass() ? "PASS" : "FAIL";
            } catch (IllegalArgumentException e) {
                verdict = "REJECT " + e.getMessage();
            }
            boolean ok = c[2].equals("PASS")
                    ? verdict.equals("PASS") && schema.equals("ACCEPT")
                    : verdict.startsWith("REJECT " + ActaJson.DATE_TIME_FORMAT_CODE + ":") && schema.startsWith("REJECT ");
            String shown = verdict.length() > 120 ? verdict.substring(0, 120) + "..." : verdict;
            System.out.println("SIGNED|" + ok + "|signed " + c[0] + " respelled " + c[1] + "|schema="
                    + (schema.startsWith("REJECT") ? "REJECT" : schema) + "|java=" + shown);
            if (!ok) {
                failures.add(c[0] + " -> " + c[1] + " schema=" + schema + " java=" + shown);
            }
        }
        assertTrue(failures.isEmpty(), failures.toString());
    }

    /**
     * T-FZ-01 round 3 (verifier 2026-10-12, D3 and X01): the number-length / not-JSON class of the D2 defect. A number
     * literal beyond the parser's own limit (1000 digits) is VALID JSON; the schema side threw UncheckedIOException
     * (Not parseable JSON) and the Java side refused it with no code. Text that is not JSON at all (12., a truncated
     * file, a depth bomb) was a throw on the schema side too. Now, on every row, the schema side RETURNS a violation
     * (never a throw) and the Java side NAMES a code, and the verdicts agree. The two controls make the test able to
     * return both outcomes: a genuine number and a 1000-digit number (within the parser limit, refused by RANGE).
     */
    @Test
    void numberLiteralsBeyondTheParserLimitAndTextThatIsNotJsonAreRefusedWithANamedReasonOnBothSides() throws Exception {
        ObjectNode pay = (ObjectNode) M.readTree(ActaJson.toJson(paymentAt(NOW)));
        String sum = "/cumulativeDayTotalMinorIncludingThis";
        String digits1001 = "1" + "0".repeat(1000);
        String number = ActaJson.TYPE_MISMATCH_CODE;
        String notParseable = ActaJson.NOT_PARSEABLE_CODE;
        // label | json | expected | Java code prefix ("" = any ACTA_JSON_ code) | text the schema violation must contain
        List<String[]> rows = new ArrayList<>();
        rows.add(new String[] {"D3 1001-digit integer", plant(pay, sum, digits1001), "REJECT", number, "$.cumulativeDayTotalMinorIncludingThis:"});
        rows.add(new String[] {"D3 negative 1001-digit integer", plant(pay, sum, "-" + digits1001), "REJECT", number, "$.cumulativeDayTotalMinorIncludingThis:"});
        rows.add(new String[] {"D3 1010-char decimal worth int64-max", plant(pay, sum, "9223372036854775807." + "0".repeat(990)), "REJECT", number, "$.cumulativeDayTotalMinorIncludingThis:"});
        rows.add(new String[] {"D3 2000-char decimal", plant(pay, sum, "0." + "0".repeat(1998) + "1"), "REJECT", number, "$.cumulativeDayTotalMinorIncludingThis:"});
        rows.add(new String[] {"D3 1001-digit integer in an int32 field", plant(pay, "/mandateSnapshot/version", digits1001), "REJECT", number, "$.mandateSnapshot.version:"});
        rows.add(new String[] {"D3 1001-digit integer in a text field", plant(pay, "/event/currency", digits1001), "REJECT", number, "$.event.currency:"});
        rows.add(new String[] {"D3 1001-digit integer in an unknown property", plant(pay, "/zzUnknown", digits1001), "REJECT", number, "$"});
        rows.add(new String[] {"D3 100000-digit integer", plant(pay, sum, "1" + "0".repeat(99_999)), "REJECT", number, "$.cumulativeDayTotalMinorIncludingThis:"});
        rows.add(new String[] {"control 1000-digit integer (range, not the parser limit)", plant(pay, sum, "1" + "0".repeat(999)), "REJECT", number, "$.cumulativeDayTotalMinorIncludingThis:"});
        rows.add(new String[] {"control int64-max", plant(pay, sum, "9223372036854775807"), "ACCEPT", "", ""});
        rows.add(new String[] {"control 70000.000", plant(pay, "/event/amountMinor", "70000.000"), "ACCEPT", "", ""});
        rows.add(new String[] {"X01 12.", plant(pay, sum, "12."), "REJECT", notParseable, "$: not parseable JSON"});
        rows.add(new String[] {"X truncated document", pay.toString().substring(0, 80), "REJECT", notParseable, "$: not parseable JSON"});
        rows.add(new String[] {"X trailing comma", pay.toString().substring(0, pay.toString().length() - 1) + ",}", "REJECT", notParseable, "$: not parseable JSON"});
        rows.add(new String[] {"X depth bomb (1001 arrays) in a number field", plant(pay, sum, "[".repeat(1001) + "]".repeat(1001)), "REJECT", "", "$: not parseable JSON"});
        List<String> failures = new ArrayList<>();
        int accepted = 0;
        int refused = 0;
        for (String[] row : rows) {
            String schema = schemaVerdict(row[1]);
            String java = javaVerdict(row[1]);
            String schemaWord = schema.equals("ACCEPT") ? "ACCEPT" : schema.startsWith("REJECT [") ? "REJECT" : schema;
            String javaWord = java.equals("ACCEPT") ? "ACCEPT" : java.startsWith("REJECT ") ? "REJECT" : java;
            List<String> wrong = new ArrayList<>();
            if (!schemaWord.equals(javaWord)) {
                wrong.add("schema and Java disagree");
            }
            if (!schemaWord.equals(row[2]) || !javaWord.equals(row[2])) {
                wrong.add("expected " + row[2]);
            }
            if (row[2].equals("REJECT")) {
                if (!schema.contains(row[4])) {
                    wrong.add("schema does not name " + row[4]);
                }
                if (!java.startsWith("REJECT " + (row[3].isEmpty() ? "ACTA_JSON_" : row[3] + ":"))) {
                    wrong.add("Java does not name " + (row[3].isEmpty() ? "an ACTA_JSON_ code" : row[3]));
                }
            }
            String schemaShown = schema.length() > 200 ? schema.substring(0, 200) + "..." : schema;
            String javaShown = java.length() > 110 ? java.substring(0, 110) + "..." : java;
            System.out.println("AGREE-D3|" + (wrong.isEmpty() ? "OK" : "FAIL " + wrong) + "|" + row[0] + "|schema="
                    + schemaShown.replace("\n", "\\n") + "|java=" + javaShown.replace("\n", "\\n"));
            if (wrong.isEmpty()) {
                if (row[2].equals("ACCEPT")) {
                    accepted++;
                } else {
                    refused++;
                }
            } else {
                failures.add(row[0] + " " + wrong + " schema=" + schemaShown + " java=" + javaShown);
            }
        }
        System.out.println("SUMMARY-AGREE-D3|rows=" + rows.size() + "|agree=" + (accepted + refused) + "|bothAccept="
                + accepted + "|bothRefuseNamed=" + refused + "|failures=" + failures.size());
        assertTrue(failures.isEmpty(), failures.size() + " of " + rows.size() + " rows fail: " + failures);
        assertTrue(accepted >= 2 && refused >= 12, "anti-inert: both outcomes reached, accept=" + accepted
                + " refuse=" + refused);
    }
}
