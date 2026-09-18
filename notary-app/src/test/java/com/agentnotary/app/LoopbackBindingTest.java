package com.agentnotary.app;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;

/**
 * PRIVACY-DESIGN-v0 change C1 / ACTION A8, closing finding P-4.
 *
 * <p><b>The finding.</b> {@code notary-app} declares {@code spring-boot-starter-web} and
 * {@code -validation} and <b>no</b> {@code spring-boot-starter-security}: there is no filter chain, and
 * no endpoint of this service has ANY authentication. {@code GET /api/actas} returns every acta of every
 * principal; {@code GET /api/actas/audit-chain} returns the whole chain audit; {@code GET
 * /api/mandates/{id}} returns the full mandate including {@code principalId}, {@code agentId} and
 * {@code openingBalanceMinor}. Spring Boot's default binding is {@code 0.0.0.0}, so until the config line
 * existed, one unauthenticated request from anywhere on the same network - a cafe wifi during a demo, a
 * client's office LAN - dumped everything.
 *
 * <p>Beta 2 is local-only by decision, so the correct control for this window is one line of config plus
 * this test, not an auth stack. The test checks BOTH the value Spring actually binds AND the PACKAGED
 * RESOURCE that ships, because a property could be injected by a test context and absent from the jar.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class LoopbackBindingTest {

    /** Bound by the real Spring binder from the real application.yml. */
    @Value("${server.address:MISSING}")
    private String boundAddress;

    @Test
    void springBindsTheConfiguredLoopbackAddress() {
        assertEquals("127.0.0.1", boundAddress,
                "server.address must be 127.0.0.1; a missing value means Spring Boot binds 0.0.0.0 and "
                        + "every unauthenticated endpoint is reachable from the whole network");
    }

    @Test
    void thePackagedApplicationYaml_declaresTheLoopbackAddress() throws IOException {
        try (InputStream in = LoopbackBindingTest.class.getResourceAsStream("/application.yml")) {
            assertTrue(in != null, "application.yml must be on the classpath");
            String yaml = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            assertTrue(yaml.contains("address: 127.0.0.1"),
                    "the SHIPPED resource, not just a test context, must carry the loopback binding:\n" + yaml);
            assertTrue(yaml.contains("NO ENDPOINT OF THIS SERVICE HAS ANY AUTHENTICATION"),
                    "the config must say WHY the binding matters, where the next person to edit it looks");
        }
    }

    /** The README must SAY that no endpoint has authentication. A config line nobody knows about is not a
     *  control: whoever exposes this service will be reading the README, not the YAML. */
    @Test
    void theReadmeDisclosesThatNoEndpointHasAuthentication() {
        String text = readme().toLowerCase(Locale.ROOT);
        for (String required : List.of("no endpoint", "authentication", "127.0.0.1")) {
            assertTrue(text.contains(required.toLowerCase(Locale.ROOT)), "README must disclose: " + required);
        }
    }

    private static String readme() {
        Path start = Path.of(System.getProperty("user.dir")).toAbsolutePath();
        for (Path dir = start; dir != null; dir = dir.getParent()) {
            Path candidate = dir.resolve("README.md");
            if (Files.isRegularFile(candidate)) {
                try {
                    String text = Files.readString(candidate, StandardCharsets.UTF_8);
                    if (text.contains("# Agent Notary")) {
                        return text;
                    }
                } catch (IOException e) {
                    fail("Found " + candidate + " but could not read it: " + e.getMessage());
                }
            }
        }
        return fail("Could not locate the Agent Notary README.md walking up from " + start);
    }
}
