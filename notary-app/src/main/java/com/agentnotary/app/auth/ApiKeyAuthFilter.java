package com.agentnotary.app.auth;

import com.agentnotary.app.ingest.IngestRefusedException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Optional;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Authenticates EVERY request against {@link ApiKeyRegistry} (FIX 1 of 2026-09-24 for writes; ROUND 2 of the
 * same day, owner's third fix, for reads) - on every path, so an endpoint added later is covered by default.
 * The only exceptions are {@link #OPEN_READ_PATHS} (GET/HEAD) and OPTIONS (a CORS preflight carries no
 * credential and returns no data).
 *
 * <p>Missing, malformed ({@code Authorization} not {@code Bearer <key>}) and unknown keys all get the SAME
 * {@code 401} body and a {@code WWW-Authenticate: Bearer} header; the body carries no hint of the expected
 * value, and neither the body nor the log ever carries the presented one. On success the bound principal id
 * is stored as the request attribute {@link #AUTHENTICATED_PRINCIPAL} (a client cannot set a request
 * attribute), and the controllers refuse with {@code 403} any request acting for a different principal
 * ({@link #requireBound}).
 *
 * <p>Open without a key: ONLY {@code GET /api/notary/public-key}, which is what offline verification of an
 * acta the holder already has needs, and which reveals no principal data. There is no health endpoint and no
 * server-side verify endpoint in this build (verification is the offline CLI). Every other read returns only
 * the key's principal's data (see {@code ActaController}, {@code MandateController}).
 */
public class ApiKeyAuthFilter extends OncePerRequestFilter {

    public static final String AUTHENTICATED_PRINCIPAL = "com.agentnotary.app.auth.authenticatedPrincipal";
    public static final String UNAUTHENTICATED_CODE = "API_KEY_REQUIRED";
    public static final String NOT_BOUND_CODE = "PRINCIPAL_NOT_BOUND_TO_API_KEY";

    /** The only paths a GET/HEAD may reach without a key: they reveal no principal data. */
    public static final Set<String> OPEN_READ_PATHS = Set.of("/api/notary/public-key");
    private static final Set<String> OPEN_READ_METHODS = Set.of("GET", "HEAD");
    private static final String UNAUTHENTICATED_BODY = "{\"code\":\"" + UNAUTHENTICATED_CODE + "\",\"message\":\""
            + UNAUTHENTICATED_CODE + ": this request needs a valid API key, sent as the header "
            + "'Authorization: Bearer <key>'. Nothing was registered, no acta was produced and nothing was read.\"}";
    private static final Logger log = LoggerFactory.getLogger(ApiKeyAuthFilter.class);

    private final ApiKeyRegistry registry;

    public ApiKeyAuthFilter(ApiKeyRegistry registry) {
        this.registry = registry;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if ("OPTIONS".equals(request.getMethod())
                || (OPEN_READ_METHODS.contains(request.getMethod()) && OPEN_READ_PATHS.contains(request.getRequestURI()))) {
            chain.doFilter(request, response);
            return;
        }
        Optional<String> principal = registry.authenticate(bearerTokenOrNull(request.getHeader("Authorization")));
        if (principal.isEmpty()) {
            log.warn("Refused {} {}: no valid API key presented (401).", request.getMethod(), request.getRequestURI());
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            response.setHeader("WWW-Authenticate", "Bearer realm=\"fidez-notary\"");
            response.setContentType("application/json");
            response.setCharacterEncoding("UTF-8");
            response.getWriter().write(UNAUTHENTICATED_BODY);
            return;
        }
        request.setAttribute(AUTHENTICATED_PRINCIPAL, principal.get());
        chain.doFilter(request, response);
    }

    static String bearerTokenOrNull(String header) {
        if (header == null || !header.regionMatches(true, 0, "Bearer ", 0, 7)) {
            return null;
        }
        String token = header.substring(7).trim();
        return token.isEmpty() ? null : token;
    }

    /**
     * Refuses with {@code 403} a request whose key is bound to a principal other than the one it acts for.
     * Value-free: neither principal id is named.
     */
    public static void requireBound(String authenticatedPrincipal, String actingForPrincipal) {
        if (authenticatedPrincipal == null || !authenticatedPrincipal.equals(actingForPrincipal)) {
            throw new IngestRefusedException(NOT_BOUND_CODE, NOT_BOUND_CODE + ": the API key presented is not "
                    + "bound to the principal this request acts for. Nothing was registered and no acta was "
                    + "produced.", 403);
        }
    }
}
