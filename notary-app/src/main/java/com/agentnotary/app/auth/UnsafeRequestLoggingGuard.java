package com.agentnotary.app.auth;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.event.ApplicationEnvironmentPreparedEvent;
import org.springframework.boot.context.logging.LoggingApplicationListener;
import org.springframework.boot.diagnostics.AbstractFailureAnalyzer;
import org.springframework.boot.diagnostics.FailureAnalysis;
import org.springframework.boot.logging.LogLevel;
import org.springframework.boot.logging.LoggerConfiguration;
import org.springframework.boot.logging.LoggingSystem;
import org.springframework.context.ApplicationListener;
import org.springframework.core.Ordered;
import org.springframework.core.env.Environment;

/**
 * Round 3 of 2026-09-24 (round-2 gate row 1b', action A4): the notary REFUSES TO START when its logging is set up so
 * that the raw {@code Authorization: Bearer <API key>} header would reach the log.
 *
 * <p>The {@code application.yml} pin (Tomcat's raw-request loggers at INFO) held against {@code logging.level.root=TRACE}
 * but not against a single operator setting: the environment variable {@code LOGGING_LEVEL_ORG_APACHE_COYOTE=TRACE},
 * a CHILD logger such as {@code -Dlogging.level.org.apache.coyote.http11=TRACE} (a child's own level beats the parent
 * pin), a logback config naming such a child, or {@code spring.mvc.log-request-details=true} (which makes Spring MVC's
 * DispatcherServlet print the headers unmasked). Each put the key in the log 13-21 times (measured by the round-2 gate).
 *
 * <p>When: on {@link ApplicationEnvironmentPreparedEvent}, ordered right after {@link LoggingApplicationListener}, which
 * is the point where the logging system has read every source (config file, {@code logging.level.*} from yml, system
 * properties, environment variables and command line). That is before the application context and the web server
 * exist, so no request can be served, and therefore logged, under an unsafe setting. What: every logger the logging
 * system knows under {@link #RAW_REQUEST_LOGGER_PREFIXES}, plus each prefix logger itself (evaluated through its nearest
 * existing ancestor when the logging system has not created it yet), refused if its EFFECTIVE level is DEBUG or TRACE; and the
 * request-details flag refused whenever it is true, whatever the level, because a level can be lowered later without
 * a restart. Registered in {@code META-INF/spring.factories}, so it also runs in every {@code @SpringBootTest}.
 *
 * <p>Round-3 gate of 2026-09-24, action A3: the Tomcat ACCESS LOG is a second route. With
 * {@code server.tomcat.accesslog.enabled=true} and a pattern holding {@code %{Authorization}i}, Tomcat writes the header
 * value - the key - into the access-log file on every request (measured: 1 hit per authenticated request, notary up). It
 * is refused too when the pattern names any header in {@link #API_KEY_HEADERS} (case-insensitive, as HTTP header names
 * are). The two settings are read through Spring Boot's {@link Binder}, the same binding that configures Tomcat, so every
 * source (yml, environment variable, system property, command line) and relaxed name counts.
 */
public class UnsafeRequestLoggingGuard implements ApplicationListener<ApplicationEnvironmentPreparedEvent>, Ordered {

    /** The first words of the refusal; tests and operators search for them. */
    public static final String REFUSAL = "REFUSING TO START";

    /** Loggers whose DEBUG/TRACE output includes the raw request, headers included. Same set as the yml pin. */
    public static final List<String> RAW_REQUEST_LOGGER_PREFIXES =
            List.of("org.apache.coyote", "org.apache.tomcat.util.net", "org.apache.tomcat.util.http");

    /** Spring MVC's switch that makes request logging print header values instead of masking them. */
    public static final String REQUEST_DETAILS_PROPERTY = "spring.mvc.log-request-details";

    /** Spring Boot's switch for Tomcat's access log (off by default). */
    public static final String ACCESS_LOG_ENABLED_PROPERTY = "server.tomcat.accesslog.enabled";

    /** Spring Boot's access-log pattern ({@code common} by default; {@code %{Header}i} prints a request header). */
    public static final String ACCESS_LOG_PATTERN_PROPERTY = "server.tomcat.accesslog.pattern";

    /** Request headers that carry the API key; {@code ApiKeyAuthFilter} reads only {@code Authorization}. */
    public static final List<String> API_KEY_HEADERS = List.of("Authorization");

    /** Tomcat's request-header element: {@code %{name}i}. */
    private static final Pattern REQUEST_HEADER_ELEMENT = Pattern.compile("%\\{([^}]*)\\}i");

    /** Round 5 (2026-09-25, S65b): {@code %r} is the request line (method, URL WITH its query string, protocol) and
     *  {@code %q} the query string alone. With the access log on, either writes an API key a client wrongly put in the
     *  URL to disk - the request is refused 401, and until this round the key still landed in the file (1 hit per
     *  request, measured 2026-09-25). {@code %{name}r} is a request ATTRIBUTE, not the request line, and is allowed. */
    private static final Pattern REQUEST_LINE_OR_QUERY_ELEMENT = Pattern.compile("%[rq]");

    /** Tomcat's named patterns ({@code AccessLogValve}); Spring Boot's default is {@code common}. Both contain {@code %r}. */
    static final Map<String, String> NAMED_ACCESS_LOG_PATTERNS = Map.of(
            "common", "%h %l %u %t \"%r\" %s %b",
            "combined", "%h %l %u %t \"%r\" %s %b \"%{Referer}i\" \"%{User-Agent}i\"");

    @Override
    public int getOrder() {
        return LoggingApplicationListener.DEFAULT_ORDER + 1;
    }

    @Override
    public void onApplicationEvent(ApplicationEnvironmentPreparedEvent event) {
        List<String> offending = offendingSettings(event.getEnvironment(),
                LoggingSystem.get(event.getSpringApplication().getClassLoader()));
        if (!offending.isEmpty()) {
            throw new Refusal(offending);
        }
    }

    /** Value-free list of what is unsafe, e.g. {@code org.apache.coyote.http11=TRACE}; empty when safe. */
    static List<String> offendingSettings(Environment environment, LoggingSystem logging) {
        List<String> offending = new ArrayList<>();
        if (Boolean.TRUE.equals(environment.getProperty(REQUEST_DETAILS_PROPERTY, Boolean.class, false))) {
            offending.add(REQUEST_DETAILS_PROPERTY + "=true");
        }
        TreeSet<String> loggers = new TreeSet<>();
        for (String prefix : RAW_REQUEST_LOGGER_PREFIXES) {
            LogLevel inherited = levelAPrefixLoggerWouldGet(logging, prefix);
            if (inherited == LogLevel.TRACE || inherited == LogLevel.DEBUG) {
                loggers.add(prefix + "=" + inherited);
            }
        }
        for (LoggerConfiguration c : logging.getLoggerConfigurations()) {
            if (isUnderARawRequestPrefix(c.getName()) && isVerbose(c)) {
                loggers.add(describe(c));
            }
        }
        offending.addAll(loggers);
        String accessLog = accessLogSettingOrNull(environment);
        if (accessLog != null) {
            offending.add(accessLog);
        }
        return offending;
    }

    /**
     * Names the access-log setting when it would write the API key to disk: the access log is enabled AND its pattern
     * prints a header of {@link #API_KEY_HEADERS}. {@code null} when safe (log off, or no such header in the pattern).
     * The message carries the setting names and the offending element only, never a header value.
     */
    static String accessLogSettingOrNull(Environment environment) {
        Binder binder = Binder.get(environment);
        if (!binder.bind(ACCESS_LOG_ENABLED_PROPERTY, Boolean.class).orElse(false)) {
            return null;
        }
        String pattern = binder.bind(ACCESS_LOG_PATTERN_PROPERTY, String.class).orElse("common");
        String expanded = NAMED_ACCESS_LOG_PATTERNS.getOrDefault(pattern, pattern);
        Matcher m = REQUEST_HEADER_ELEMENT.matcher(expanded);
        while (m.find()) {
            String header = m.group(1).trim();
            for (String keyHeader : API_KEY_HEADERS) {
                if (keyHeader.equalsIgnoreCase(header)) {
                    return ACCESS_LOG_PATTERN_PROPERTY + " prints the " + keyHeader + " header (" + m.group()
                            + ") with " + ACCESS_LOG_ENABLED_PROPERTY + "=true";
                }
            }
        }
        Matcher q = REQUEST_LINE_OR_QUERY_ELEMENT.matcher(expanded);
        if (q.find()) {
            String where = expanded.equals(pattern) ? "" : " inside the named pattern '" + pattern + "'";
            return ACCESS_LOG_PATTERN_PROPERTY + " writes the request line or the query string (" + q.group() + where
                    + ") with " + ACCESS_LOG_ENABLED_PROPERTY + "=true, so an API key wrongly sent in the URL would land "
                    + "in the access log";
        }
        return null;
    }

    /**
     * The effective level of {@code prefix}, or - when the logging system has not created that logger (say, a
     * replaced application.yml dropped the pin) - of its nearest existing ancestor, which is the level the logger
     * WILL get when Tomcat creates it. Ends at the root logger.
     */
    private static LogLevel levelAPrefixLoggerWouldGet(LoggingSystem logging, String prefix) {
        for (String name = prefix; name != null; name = name.contains(".") ? name.substring(0, name.lastIndexOf('.')) : null) {
            LoggerConfiguration c = logging.getLoggerConfiguration(name);
            if (c != null && c.getEffectiveLevel() != null) {
                return c.getEffectiveLevel();
            }
        }
        LoggerConfiguration root = logging.getLoggerConfiguration(LoggingSystem.ROOT_LOGGER_NAME);
        return root == null ? null : root.getEffectiveLevel();
    }

    private static boolean isUnderARawRequestPrefix(String name) {
        for (String prefix : RAW_REQUEST_LOGGER_PREFIXES) {
            if (name.equals(prefix) || name.startsWith(prefix + ".")) {
                return true;
            }
        }
        return false;
    }

    private static boolean isVerbose(LoggerConfiguration c) {
        LogLevel level = c == null ? null : c.getEffectiveLevel();
        return level == LogLevel.TRACE || level == LogLevel.DEBUG;
    }

    private static String describe(LoggerConfiguration c) {
        return c.getName() + "=" + c.getEffectiveLevel();
    }

    /** Thrown to stop the start-up; carries no key and no request data, only setting names and levels. */
    public static class Refusal extends IllegalStateException {

        private final List<String> offending;

        Refusal(List<String> offending) {
            super(REFUSAL + ": unsafe request logging. At these settings the raw 'Authorization: Bearer <API key>' "
                    + "header would be written to the log: " + offending);
            this.offending = List.copyOf(offending);
        }

        public List<String> offending() {
            return offending;
        }
    }

    /** Prints the refusal as Spring Boot's "APPLICATION FAILED TO START" report instead of a bare stack trace. */
    public static class RefusalAnalyzer extends AbstractFailureAnalyzer<Refusal> {

        @Override
        protected FailureAnalysis analyze(Throwable rootFailure, Refusal cause) {
            return new FailureAnalysis(cause.getMessage(),
                    "Keep every logger under " + RAW_REQUEST_LOGGER_PREFIXES + " at INFO or above (check the "
                            + "LOGGING_LEVEL_* environment variables, -Dlogging.level.* system properties, "
                            + "--logging.level.* arguments and any logging.config file, child loggers included), and "
                            + "leave " + REQUEST_DETAILS_PROPERTY + " unset or false. If " + ACCESS_LOG_ENABLED_PROPERTY
                            + "=true, remove every %{Authorization}i, %r and %q element from " + ACCESS_LOG_PATTERN_PROPERTY
                            + " (the named patterns 'common' - the default - and 'combined' contain %r; print the path "
                            + "without its query string with %m %U instead). See README, section Limits.",
                    cause);
        }
    }
}
