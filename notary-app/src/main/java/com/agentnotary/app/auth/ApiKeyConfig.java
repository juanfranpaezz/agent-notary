package com.agentnotary.app.auth;

import java.io.IOException;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.web.context.WebServerInitializedEvent;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.core.Ordered;
import org.springframework.context.ApplicationListener;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.Environment;
import org.springframework.core.env.PropertySource;
import org.springframework.core.env.StandardEnvironment;

/**
 * Wires authentication (FIX 1 of 2026-09-24). FAIL-CLOSED: with zero keys configured the application
 * REFUSES TO START. There is no profile, flag or property that opens an unauthenticated mode; the test
 * suite starts only because a test-classpath {@link ApiKeyRegistry.Source} bean supplies a synthetic key
 * generated in memory.
 *
 * <p>Key values are read from the process ENVIRONMENT ({@value #KEYS_ENV}) or from a FILE whose path is
 * given by {@value #KEYS_FILE_ENV} or {@value #KEYS_FILE_PROPERTY}; the path may come from anywhere, a key
 * value may not. A key value supplied as a Spring property (command line, system property, application.yml)
 * is detected and refused, never used, because argv is visible to every process listing on the machine.
 */
@Configuration
public class ApiKeyConfig {

    public static final String KEYS_ENV = "FIDEZ_API_KEYS";
    public static final String KEYS_FILE_ENV = "FIDEZ_API_KEYS_FILE";
    public static final String KEYS_FILE_PROPERTY = "agent-notary.auth.keys-file";

    /** Property names that would carry a key VALUE; any of them outside the OS environment is refused. */
    static final List<String> FORBIDDEN_VALUE_PROPERTIES = List.of(KEYS_ENV, "agent-notary.auth.keys");

    private static final Logger log = LoggerFactory.getLogger(ApiKeyConfig.class);

    @Bean
    public ApiKeyRegistry apiKeyRegistry(Environment environment, ObjectProvider<ApiKeyRegistry.Source> sources) {
        return load(System::getenv, environment, sources.orderedStream().toList());
    }

    /** Package-visible so a test can drive every branch with an explicit environment. */
    static ApiKeyRegistry load(Function<String, String> getenv, Environment environment,
                               List<ApiKeyRegistry.Source> sources) {
        refuseKeyValuesOutsideTheEnvironment(environment);
        ApiKeyRegistry registry = new ApiKeyRegistry();
        List<String> loadedFrom = new ArrayList<>();

        String inline = getenv.apply(KEYS_ENV);
        if (inline != null && !inline.isBlank()) {
            ApiKeyRegistry.parseInto(registry, inline.replace(',', '\n'), "environment variable " + KEYS_ENV);
            loadedFrom.add("env " + KEYS_ENV);
        }
        String file = getenv.apply(KEYS_FILE_ENV);
        if (file == null || file.isBlank()) {
            file = environment.getProperty(KEYS_FILE_PROPERTY);
        }
        if (file != null && !file.isBlank()) {
            String text;
            try {
                text = Files.readString(Path.of(file.trim()), StandardCharsets.UTF_8);
            } catch (IOException e) {
                throw new IllegalStateException("Refusing to start: the API keys file " + file.trim()
                        + " cannot be read (" + e.getClass().getSimpleName() + ").", e);
            }
            ApiKeyRegistry.parseInto(registry, text, "keys file " + file.trim());
            loadedFrom.add("keys file");
        }
        for (ApiKeyRegistry.Source source : sources) {
            source.forEachKey((principal, key) -> registry.register(principal, key, source.describe()));
            loadedFrom.add(source.describe());
        }

        if (registry.size() == 0) {
            throw new IllegalStateException("Refusing to start: no API key is configured, and this notary has NO "
                    + "unauthenticated mode. Set " + KEYS_FILE_ENV + " (or " + KEYS_FILE_PROPERTY + ") to a file of "
                    + "'principalId=key' lines, or set " + KEYS_ENV + " in the process environment. Keys are "
                    + "never accepted on the command line.");
        }
        log.info("API keys loaded: {} key(s) for {} principal(s), from {}. Every request except GET /api/notary/public-key requires "
                + "'Authorization: Bearer <key>'.", registry.size(), registry.principalCount(), loadedFrom);
        return registry;
    }

    private static void refuseKeyValuesOutsideTheEnvironment(Environment environment) {
        if (!(environment instanceof ConfigurableEnvironment configurable)) {
            return;
        }
        for (PropertySource<?> source : configurable.getPropertySources()) {
            String name = source.getName();
            // The OS environment is the one legitimate place; "configurationProperties" is Spring Boot's
            // aggregate view OVER every source (including the environment), so it is skipped, not trusted.
            if (StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME.equals(name)
                    || "configurationProperties".equals(name)) {
                continue;
            }
            for (String forbidden : FORBIDDEN_VALUE_PROPERTIES) {
                if (source.containsProperty(forbidden)) {
                    throw new IllegalStateException("Refusing to start: an API key value was supplied as the "
                            + "property '" + forbidden + "' in property source '" + name + "'. Key values are "
                            + "accepted only from the process environment (" + KEYS_ENV + ") or a keys file ("
                            + KEYS_FILE_ENV + "); a key on the command line is visible to every process listing.");
                }
            }
        }
    }

    /** The authentication filter, on every path; it passes GET/HEAD/OPTIONS and authenticates the rest. */
    @Bean
    public FilterRegistrationBean<ApiKeyAuthFilter> apiKeyAuthFilter(ApiKeyRegistry registry) {
        FilterRegistrationBean<ApiKeyAuthFilter> registration = new FilterRegistrationBean<>(new ApiKeyAuthFilter(registry));
        registration.addUrlPatterns("/*");
        registration.setOrder(Ordered.HIGHEST_PRECEDENCE + 10);
        return registration;
    }

    /** Logs one WARNING line when the web server is bound to anything but a loopback address. */
    @Bean
    public ApplicationListener<WebServerInitializedEvent> nonLoopbackBindWarning(Environment environment) {
        return event -> {
            String warning = nonLoopbackBindWarningOrNull(environment.getProperty("server.address"));
            if (warning != null) {
                log.warn(warning);
            }
        };
    }

    /** The warning for this bind address, or {@code null} for a loopback address. */
    static String nonLoopbackBindWarningOrNull(String serverAddress) {
        String exposure = " Every endpoint except GET /api/notary/public-key requires an API key and returns only "
                + "the key's own principal's actas and mandates, but the service has no TLS: keys and data cross the "
                + "network in clear text to anyone who can reach this port.";
        if (serverAddress == null || serverAddress.isBlank()) {
            return "WARNING: server.address is not set, so the notary listens on EVERY network interface." + exposure;
        }
        try {
            if (InetAddress.getByName(serverAddress.trim()).isLoopbackAddress()) {
                return null;
            }
        } catch (UnknownHostException e) {
            return "WARNING: server.address '" + serverAddress + "' does not resolve; it is not known to be "
                    + "loopback." + exposure;
        }
        return "WARNING: the notary is bound to NON-LOOPBACK address " + serverAddress + "." + exposure;
    }
}
