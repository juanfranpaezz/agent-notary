package com.agentnotary.app.auth;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.env.SystemEnvironmentPropertySource;
import org.springframework.mock.env.MockEnvironment;

/**
 * Round-3 gate of 2026-09-24, action A3: both outcomes of the access-log check, fast and in-process. The real-wiring
 * proof (a child JVM that refuses to start, and that came up and wrote the key to its access log before the check) is
 * {@link UnsafeRequestLoggingRefusalTest#anAccessLogPatternEchoingTheAuthorizationHeaderRefusesToStart}.
 */
class UnsafeAccessLogPatternGuardTest {

    private static MockEnvironment env(String enabledOrNull, String patternOrNull) {
        MockEnvironment e = new MockEnvironment();
        if (enabledOrNull != null) {
            e.setProperty("server.tomcat.accesslog.enabled", enabledOrNull);
        }
        if (patternOrNull != null) {
            e.setProperty("server.tomcat.accesslog.pattern", patternOrNull);
        }
        return e;
    }

    @Test
    void refusesAPatternThatPrintsTheAuthorizationHeader_inAnyCase() {
        for (String pattern : new String[] {"%h %r %{Authorization}i", "%h_%r_%{Authorization}i", "%{authorization}i",
                "%t %{ AUTHORIZATION }i %s"}) {
            String named = UnsafeRequestLoggingGuard.accessLogSettingOrNull(env("true", pattern));
            assertNotNull(named, "must refuse: " + pattern);
            assertTrue(named.startsWith("server.tomcat.accesslog.pattern"), "names the setting: " + named);
        }
    }

    @Test
    void refusesTheSameSettingGivenAsEnvironmentVariables() {
        StandardEnvironment e = new StandardEnvironment();
        e.getPropertySources().addFirst(new SystemEnvironmentPropertySource("test-env", Map.of(
                "SERVER_TOMCAT_ACCESSLOG_ENABLED", "true", "SERVER_TOMCAT_ACCESSLOG_PATTERN", "%h %{Authorization}i")));
        assertNotNull(UnsafeRequestLoggingGuard.accessLogSettingOrNull(e));
    }

    @Test
    void allowsSafePatternsAndADisabledAccessLog() {
        assertNull(UnsafeRequestLoggingGuard.accessLogSettingOrNull(env(null, null)), "default: access log off");
        assertNull(UnsafeRequestLoggingGuard.accessLogSettingOrNull(env("true", null)), "on, default pattern (common)");
        assertNull(UnsafeRequestLoggingGuard.accessLogSettingOrNull(env("true", "common")));
        assertNull(UnsafeRequestLoggingGuard.accessLogSettingOrNull(env("true", "combined")));
        assertNull(UnsafeRequestLoggingGuard.accessLogSettingOrNull(env("true", "%h %r %{User-Agent}i %{X-Request-Id}i")));
        assertNull(UnsafeRequestLoggingGuard.accessLogSettingOrNull(env("false", "%h %{Authorization}i")),
                "the access log is off, so the pattern writes nothing");
        assertNull(UnsafeRequestLoggingGuard.accessLogSettingOrNull(env(null, "%h %{Authorization}i")),
                "enabled unset = off");
    }
}
