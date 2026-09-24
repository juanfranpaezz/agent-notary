package com.agentnotary.app;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import org.apache.catalina.connector.Connector;
import org.apache.coyote.AbstractProtocol;
import org.apache.coyote.ProtocolHandler;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.boot.web.embedded.tomcat.TomcatWebServer;
import org.springframework.boot.web.server.WebServer;
import org.springframework.boot.web.servlet.context.ServletWebServerApplicationContext;
import org.springframework.http.ResponseEntity;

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
 * <p><b>Correction, 2026-09-22 - what this class used to check and why that was not enough.</b> Until
 * this build the class checked a PROPERTY ({@code @Value("${server.address}")}) and the TEXT of the
 * packaged {@code application.yml}. Neither of those is the bind. A runtime override - the
 * {@code SERVER_ADDRESS} environment variable, {@code -Dserver.address=...}, a Spring profile, a
 * {@code WebServerFactoryCustomizer} bean, a container publishing the port - can put this service on a
 * public interface while the yaml on disk still reads {@code 127.0.0.1}. The claim this class exists to
 * defend is <b>"this service is not reachable from off this machine"</b>, and a file-text assertion
 * cannot go red for the case that breaks that claim. So the load-bearing cases are now:
 *
 * <ol>
 *   <li>{@link #theRunningServerIsBoundToALoopbackAddress_notJustConfiguredToBe()} - reads the address
 *       the RUNNING Tomcat connector actually bound, out of the live {@code WebServer}.</li>
 *   <li>{@link #theServiceRefusesATcpConnectOnEveryNonLoopbackAddressOfThisMachine()} - opens real TCP
 *       sockets to every non-loopback address this machine owns, carrying its own positive control.</li>
 *   <li>{@link #theNoAuthenticationDisclosureIsTrueOfTheRunningService()} - the disclosure in the README
 *       and in the yaml is only worth making if it is TRUE, so it is checked against the running service
 *       rather than assumed.</li>
 * </ol>
 *
 * <p>The property case and the two document cases are KEPT, demoted to what they honestly are: a check
 * that the shipped defaults and the disclosure say the right thing. Their names say "property", "yaml"
 * and "README"; they are defence in depth, not the control.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class LoopbackBindingTest {

    /** How long a probe waits for a non-loopback address before calling it unreachable. */
    private static final int PROBE_TIMEOUT_MILLIS = 1500;

    /** Bound by the real Spring binder - this is the CONFIGURED VALUE, not the bind. */
    @Value("${server.address:MISSING}")
    private String configuredAddressProperty;

    @Autowired
    private ServletWebServerApplicationContext servletContext;

    @Autowired
    private TestRestTemplate http;

    @LocalServerPort
    private int port;

    // ------------------------------------------------------------------ the behavioural cases

    /**
     * THE control. Reads the address the running connector is actually bound to. A {@code null} bind
     * address is Tomcat's "bind every interface", which is exactly the failure this class exists for.
     */
    @Test
    void theRunningServerIsBoundToALoopbackAddress_notJustConfiguredToBe() {
        InetAddress bound = actualBoundAddressOfTheRunningServer();

        assertNotNull(bound,
                "the RUNNING connector has NO bind address set, which in Tomcat means BIND-ALL (0.0.0.0): "
                        + "every unauthenticated endpoint of this service is reachable from the whole network. "
                        + "The configured server.address property resolved to '" + configuredAddressProperty
                        + "' - a property is not a bind, which is why this case reads the connector.");
        assertTrue(bound.isLoopbackAddress(),
                "the RUNNING server is bound to " + bound.getHostAddress() + " on port " + port
                        + ", which is NOT a loopback address. NO ENDPOINT OF THIS SERVICE HAS ANY "
                        + "AUTHENTICATION, so this build is dumping every acta, every mandate and the whole "
                        + "audit chain to anyone who can route to that address. The configured server.address "
                        + "property resolved to '" + configuredAddressProperty + "'; if those two disagree, a "
                        + "runtime override (SERVER_ADDRESS, -Dserver.address, a profile, a "
                        + "WebServerFactoryCustomizer, a container port publish) is in play.");
    }

    /**
     * Reachability, not configuration. Opens a real TCP connection from this process to every
     * non-loopback address this machine owns.
     *
     * <p>It carries its OWN positive control: it first proves it can see the service on the loopback
     * address. Without that, "nothing answered anywhere" would be indistinguishable from a broken probe,
     * a closed port or a test that never ran - the inert-instrument failure this whole pass is about.
     */
    @Test
    void theServiceRefusesATcpConnectOnEveryNonLoopbackAddressOfThisMachine() throws Exception {
        List<InetAddress> external = nonLoopbackAddressesOfThisMachine();

        assertTrue(connects(InetAddress.getLoopbackAddress(), port),
                "POSITIVE CONTROL FAILED: this probe could not open a TCP connection to the service on "
                        + InetAddress.getLoopbackAddress().getHostAddress() + ":" + port + ", so a 'refused "
                        + "everywhere else' result from it would prove nothing at all. Fix the probe before "
                        + "believing its green.");

        List<String> reachable = new ArrayList<>();
        for (InetAddress address : external) {
            if (connects(address, port)) {
                reachable.add(address.getHostAddress());
            }
        }
        System.out.println("[LoopbackBindingTest] probed " + external.size() + " non-loopback address(es) of "
                + "this machine on port " + port + ": " + describe(external) + " -> reachable: " + reachable);

        assertEquals(List.of(), reachable,
                "the service ANSWERED a TCP connect on " + reachable + " (port " + port + "). "
                        + external.size() + " non-loopback address(es) of this machine were probed: "
                        + describe(external) + ". Anything that can route to those addresses can read every "
                        + "acta, every mandate and the whole audit chain without authenticating.");
    }

    /**
     * The disclosure in the README and in {@code application.yml} says NO endpoint has authentication.
     * That sentence is the reason the loopback bind is load-bearing, so it is verified against the
     * RUNNING service instead of being taken on trust: two of the endpoints the disclosure names by hand
     * are called with no credentials of any kind and must answer.
     *
     * <p>When someone finally adds an auth stack this case goes RED - correctly. The fix then is to
     * update the disclosure in both documents, not to weaken this.
     */
    /* FLIPPED 2026-09-24 (round 2, owner's third fix): the service now HAS API-key authentication, so - as the
     * paragraph above asks - both documents were corrected and this case now pins the NEW disclosure against
     * the running service: the principal-data reads answer 401 with no credential, the public key stays open. */
    @Test
    void theAuthenticationDisclosureIsTrueOfTheRunningService() {
        for (String path : List.of("/api/actas", "/api/actas/audit-chain")) {
            ResponseEntity<String> response =
                    http.getForEntity("http://127.0.0.1:" + port + path, String.class);
            assertEquals(401, response.getStatusCode().value(),
                    "GET " + path + " answered " + response.getStatusCode().value() + " to a request carrying no "
                            + "credentials, but README.md and application.yml say every principal-data read needs "
                            + "an API key. One of them is wrong.");
        }
        ResponseEntity<String> pem = http.getForEntity("http://127.0.0.1:" + port + "/api/notary/public-key", String.class);
        assertTrue(pem.getStatusCode().is2xxSuccessful(), "the public key must stay open for offline verification");
    }

    // ------------------------------------------------------------------ the kept document cases

    /** Defence in depth: the shipped DEFAULT (before any override) must still say loopback. This reads a
     *  PROPERTY, so it cannot see a programmatic bind; the connector case above is the control. */
    @Test
    void theConfiguredServerAddressProperty_resolvesToLoopback() {
        assertEquals("127.0.0.1", configuredAddressProperty,
                "server.address must be 127.0.0.1; a missing value means Spring Boot binds 0.0.0.0 and "
                        + "every unauthenticated endpoint is reachable from the whole network");
    }

    /** Defence in depth, TEXT of the packaged resource: a property could be injected by a test context
     *  and absent from the jar. This is a documentation check and nothing more. */
    @Test
    void thePackagedApplicationYaml_declaresTheLoopbackAddress() throws IOException {
        try (InputStream in = LoopbackBindingTest.class.getResourceAsStream("/application.yml")) {
            assertTrue(in != null, "application.yml must be on the classpath");
            String yaml = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            assertTrue(yaml.contains("address: 127.0.0.1"),
                    "the SHIPPED resource, not just a test context, must carry the loopback binding: " + yaml);
            assertTrue(yaml.contains("NO TLS"),
                    "the config must say WHY the binding matters (no TLS since 2026-09-24), where the next person "
                            + "to edit it looks");
        }
    }

    /** The README must SAY that no endpoint has authentication. A config line nobody knows about is not a
     *  control: whoever exposes this service will be reading the README, not the YAML. TEXT check - its
     *  behavioural half is {@link #theNoAuthenticationDisclosureIsTrueOfTheRunningService()}. */
    @Test
    void theReadmeDisclosesTheApiKeyModelAndWhyTheBindStaysLoopback() {
        String text = readme().toLowerCase(Locale.ROOT);
        for (String required : List.of("no tls", "api key", "fidez_api_keys", "127.0.0.1")) {
            assertTrue(text.contains(required.toLowerCase(Locale.ROOT)), "README must disclose: " + required);
        }
    }

    // ------------------------------------------------------------------ helpers

    /**
     * The address the LIVE connector bound, read out of the running container. Deliberately fails loudly
     * rather than returning a benign value if the container is not the Tomcat this check understands: a
     * bind check that silently cannot read the bind is worse than none.
     */
    private InetAddress actualBoundAddressOfTheRunningServer() {
        WebServer server = servletContext.getWebServer();
        if (!(server instanceof TomcatWebServer tomcat)) {
            return fail("this check reads the bound address out of the Tomcat connector and cannot be "
                    + "trusted against another container; the running WebServer is " + server.getClass());
        }
        Connector connector = tomcat.getTomcat().getConnector();
        assertNotNull(connector, "the running Tomcat has no connector, so nothing is bound at all");
        ProtocolHandler handler = connector.getProtocolHandler();
        if (!(handler instanceof AbstractProtocol<?> protocol)) {
            return fail("the connector's protocol handler is " + handler.getClass()
                    + ", which does not expose the bound address to this check");
        }
        return protocol.getAddress();
    }

    /** Every address on every up, non-loopback interface of this machine. */
    private static List<InetAddress> nonLoopbackAddressesOfThisMachine() throws Exception {
        List<InetAddress> out = new ArrayList<>();
        for (NetworkInterface nic : Collections.list(NetworkInterface.getNetworkInterfaces())) {
            if (!nic.isUp() || nic.isLoopback()) {
                continue;
            }
            for (InetAddress address : Collections.list(nic.getInetAddresses())) {
                if (!address.isLoopbackAddress() && !address.isMulticastAddress()) {
                    out.add(address);
                }
            }
        }
        return out;
    }

    private static boolean connects(InetAddress address, int port) {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(address, port), PROBE_TIMEOUT_MILLIS);
            return true;
        } catch (IOException refusedOrUnreachable) {
            return false;
        }
    }

    private static String describe(List<InetAddress> addresses) {
        List<String> out = new ArrayList<>();
        for (InetAddress address : addresses) {
            out.add(address.getHostAddress());
        }
        return out.toString();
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
