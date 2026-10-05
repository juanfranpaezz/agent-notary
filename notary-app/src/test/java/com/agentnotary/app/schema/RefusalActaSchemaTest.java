package com.agentnotary.app.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.acta.ActaBuilder;
import com.agentnotary.core.acta.ActaCanonical;
import com.agentnotary.core.acta.ActaJson;
import com.agentnotary.core.acta.ActaRecord;
import com.agentnotary.core.ledger.LedgerAccountRef;
import com.agentnotary.core.ledger.LedgerEffect;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.MandateSnapshot;
import com.agentnotary.core.model.RefusalFacts;
import com.agentnotary.core.sign.BcMlDsaSigner;
import com.agentnotary.sdk.FidezSchemas;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.networknt.schema.JsonSchema;
import com.networknt.schema.JsonSchemaFactory;
import com.networknt.schema.SpecVersion;
import java.io.InputStream;
import java.security.KeyPair;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.api.Test;

/**
 * P3-F-3 schema leg (hackathon plan v6 item 8, 2026-10-05; plant named per verifier v6-delta N32/A5): the canonical
 * acta schema the SDK packages accepts both refusal goldens; the same schema WITHOUT the {@code refusal} property (a
 * stale copy, e.g. a consumer's pre-P3-F fidez-sdk JAR) rejects them through top-level additionalProperties=false.
 * Plant (iii), schema half (N30): a control-free v5 acta that is not a refusal stays schema-rejected.
 */
class RefusalActaSchemaTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final KeyPair KEYS = BcMlDsaSigner.generateKeyPair();
    private static final Instant NOW = Instant.parse("2026-10-05T15:00:00Z");
    private static final Instant OCCURRED = Instant.parse("2026-10-05T14:59:30Z");
    private static final Instant FROM = Instant.parse("2026-10-01T00:00:00Z");
    private static final Instant UNTIL = Instant.parse("2026-12-31T00:00:00Z");
    private static final RefusalFacts REFUSAL = new RefusalFacts("PER_TRANSACTION_MAX_EXCEEDED", 1_200_000L, "USD",
            "ledger-event-42");

    private static JsonNode golden(String which) throws Exception {
        ActionEventCore event = new ActionEventCore(RefusalFacts.ACTION_TYPE, "seller-a", 0L, "USD", "rail-ref-r",
                "intent-r", OCCURRED);
        LedgerEffect noMovement = new LedgerEffect(LedgerAccountRef.principal("principal-r", "USD"),
                LedgerAccountRef.counterparty("seller-a", "USD"), 5_000_000L, 5_000_000L, 0L, 0L);
        ActaRecord acta;
        if ("control-free".equals(which)) {
            MandateSnapshot m = new MandateSnapshot("mandate-refusal", 1, "principal-r", 1_000_000L, 1_500_000L,
                    Set.of("USD"), Set.of(), Set.of(), null, Set.of(), FROM, UNTIL);
            acta = ActaBuilder.build("acta-0c0c0c0c-0000-4000-8000-0000000000cf", NOW, null, m, event, null, null, 0L, noMovement, 86_400L,
                    ActaCanonical.GENESIS_HASH, 1L, new BcMlDsaSigner(KEYS), true, true, "c3".repeat(32),
                    ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, "proposal:p1:refusal:1", null, null, null, null,
                    null, REFUSAL);
        } else {
            MandateSnapshot m = new MandateSnapshot("mandate-refusal-k5", 1, "principal-r", 1_000_000L, 5_000_000L,
                    Set.of("USD"), Set.of(), Set.of(), null, Set.of(), FROM, UNTIL, Boolean.TRUE, 86_400L, 3_000_000L,
                    10, 8_000_000L, "America/Argentina/Buenos_Aires", 2_000_000L, "CALENDAR_MONTH", null);
            acta = ActaBuilder.build("acta-0d0d0d0d-0000-4000-8000-0000000000d5", NOW, null, m, event, null, null, 1_200_000L, noMovement,
                    86_400L, ActaCanonical.GENESIS_HASH, 1L, new BcMlDsaSigner(KEYS), true, true, "d4".repeat(32),
                    ActaCanonical.EVIDENCE_SOURCE_CLIENT_SUPPLIED, "proposal:p2:refusal:1", Boolean.FALSE, 2_500_000L,
                    3, 4_000_000L, 2_600_000L, REFUSAL);
        }
        return MAPPER.readTree(ActaJson.toJson(acta));
    }

    private static JsonSchema staleActaSchemaWithoutRefusal() throws Exception {
        JsonNode schema;
        try (InputStream in = RefusalActaSchemaTest.class.getClassLoader()
                .getResourceAsStream(FidezSchemas.CLASSPATH_RESOURCE_DIR + FidezSchemas.ACTA)) {
            schema = MAPPER.readTree(in);
        }
        assertTrue(schema.get("properties").has("refusal"), "the canonical copy declares refusal");
        ((ObjectNode) schema.get("properties")).remove("refusal");
        JsonSchemaFactory factory = JsonSchemaFactory.getInstance(SpecVersion.VersionFlag.V202012,
                builder -> builder.schemaMappers(m -> m.mapPrefix(FidezSchemas.NAMESPACE, FidezSchemas.CLASSPATH_PREFIX)));
        return factory.getSchema(schema);
    }

    @ParameterizedTest
    @ValueSource(strings = {"control-free", "all-controls"})
    void canonicalSchemaAcceptsRefusal_staleCopyWithoutRefusalRejectsIt(String which) throws Exception {
        JsonNode acta = golden(which);
        List<String> fresh = FidezSchemas.violations(FidezSchemas.ACTA, acta);
        assertEquals(List.of(), fresh, "does not fire: canonical schema on the " + which + " refusal");
        assertFalse(staleActaSchemaWithoutRefusal().validate(acta).isEmpty(),
                "fires: the stale copy without refusal must reject the " + which + " refusal acta");
    }

    @Test
    void controlFreeV5ActaThatIsNotARefusalStaysSchemaRejected() throws Exception {
        ObjectNode acta = (ObjectNode) golden("control-free");
        assertEquals(List.of(), FidezSchemas.violations(FidezSchemas.ACTA, acta));
        acta.remove("refusal");
        ((ObjectNode) acta.get("event")).put("actionType", "payment");
        assertFalse(FidezSchemas.violations(FidezSchemas.ACTA, acta).isEmpty(),
                "a control-free v5 acta that is not a refusal must stay schema-rejected");
        ObjectNode bare = (ObjectNode) golden("control-free");
        bare.remove("refusal");
        assertFalse(FidezSchemas.violations(FidezSchemas.ACTA, bare).isEmpty(),
                "a control-free v5 'refusal' without refusal facts must stay schema-rejected");
    }
}
