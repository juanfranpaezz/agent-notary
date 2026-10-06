package com.agentnotary.core.acta;

import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.node.ObjectNode;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Verifier 2026-10-06 action A4: a date-time written with a zone offset that is not RFC 3339 (+0000, +00) was read by
 * Jackson as the same instant, so a signed acta verified OVERALL PASS while the schema (format date-time = RFC 3339
 * date-time) rejects it. Only Z or a +hh:mm / -hh:mm offset is accepted now. DECISION on -00:00 (2026-10-06): REFUSED.
 * RFC 3339 grammar admits it, but RFC 3339 section 4.3 gives it a different meaning from Z and +00:00 (the offset to
 * local time is unknown), the notary never writes it, and the project schema validator rejects it; refusing keeps one
 * meaning per file and keeps Java and the schema in agreement.
 */
class ActaJsonRfc3339OffsetTest {

    @Test
    void aNonRfc3339OffsetIsRefusedAtParseAtEveryDateTimePosition() throws Exception {
        int cases = 0;
        List<String> notRefused = new ArrayList<>();
        for (Map.Entry<String, ObjectNode> d : ActaParseHardeningFixtures.signedDocs().entrySet()) {
            for (String ptr : ActaParseHardeningFixtures.dateTimePointers(d.getValue(), "")) {
                String z = d.getValue().at(ptr).asText();
                String stem = z.substring(0, z.length() - 1);
                for (String offset : List.of("+0000", "+00", "-00:00", "", "+01", "+1:00", "+00:00:00")) {
                    cases++;
                    String json = ActaParseHardeningFixtures.withRaw(d.getValue(), ptr, "\"" + stem + offset + "\"");
                    try {
                        ActaJson.fromJson(json);
                        notRefused.add(d.getKey() + " " + ptr + " " + stem + offset + " parsed");
                    } catch (IllegalArgumentException e) {
                        if (!e.getMessage().startsWith("ACTA_JSON_")) {
                            notRefused.add(d.getKey() + " " + ptr + " " + offset + " -> " + e.getMessage());
                        }
                    }
                }
            }
        }
        System.out.println("A4|offset-cases=" + cases + "|not-refused=" + notRefused.size());
        assertTrue(cases >= 90, "anti-inert: only " + cases + " offset cases");
        assertTrue(notRefused.isEmpty(), "fires: " + notRefused.size() + " non-RFC-3339 offsets were not refused at "
                + "parse: " + notRefused);
    }

    @Test
    void controlRfc3339OffsetsStillParseAndTheSignedActaStillVerifies() throws Exception {
        int cases = 0;
        for (Map.Entry<String, ObjectNode> d : ActaParseHardeningFixtures.signedDocs().entrySet()) {
            for (String ptr : ActaParseHardeningFixtures.dateTimePointers(d.getValue(), "")) {
                String z = d.getValue().at(ptr).asText();
                Instant instant = Instant.parse(z);
                for (String same : List.of(z, z.substring(0, z.length() - 1) + "+00:00",
                        DateTimeFormatter.ISO_OFFSET_DATE_TIME.format(instant.atOffset(ZoneOffset.ofHours(1))),
                        DateTimeFormatter.ISO_OFFSET_DATE_TIME.format(instant.atOffset(ZoneOffset.ofHoursMinutes(-3, -30))))) {
                    cases++;
                    String json = ActaParseHardeningFixtures.withRaw(d.getValue(), ptr, "\"" + same + "\"");
                    assertTrue(ActaParseHardeningFixtures.verifiesPass(json),
                            "does-not-fire: " + d.getKey() + " " + ptr + " = " + same + " is the signed instant");
                }
            }
        }
        assertTrue(cases >= 50, "anti-inert: only " + cases + " accepted-offset cases");
    }
}
