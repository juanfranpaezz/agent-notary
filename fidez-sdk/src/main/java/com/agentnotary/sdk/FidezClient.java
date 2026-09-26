package com.agentnotary.sdk;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.ConnectException;
import java.net.NoRouteToHostException;
import java.net.URI;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * The thin ingest/replay client: the minimum an outside program needs to send events in and get an
 * acta back, against the notary as it actually runs today.
 *
 * <p><b>Thin means thin.</b> {@code java.net.http.HttpClient} from the JDK, Jackson, and the schema
 * set. No framework, no abstraction layer, no configuration system, no retry policy, no connection
 * pool tuning, no builder-of-builders. Four operations, because four is what the pilot week-1 replay
 * needs: register a mandate, submit an action, read an acta back, fetch the notary public key. The
 * offline verification step is NOT here - it already exists as {@code acta-verify.jar} and
 * {@link FidezReplayCli} shells it, because re-implementing a verifier inside the client is exactly
 * how a verifier stops being independent.
 *
 * <p><b>Every request is validated before it leaves and every response is validated when it lands.</b>
 * That is not belt-and-braces: Jackson SILENTLY DROPS an unknown field, so a misspelt
 * {@code clientActionRef} would be dropped by the server, and a retried POST after a timeout would
 * then produce a second acta and a second debit with nothing anywhere reporting a problem. The
 * request-side check turns that into a named failure before the money moves.
 *
 * <p><b>What a failure MEANS, which is the whole reason there are two of them.</b> A 4xx is a
 * {@link FidezRefusedException}: the notary read the input, said no, and wrote nothing - there the
 * client really does know. Any other unexpected status is a {@link FidezOutcomeUnknownException}: the
 * notary may or may not have acted, and this client will not pretend otherwise, because a 500 that
 * arrives AFTER the ledger write is exactly the case where "nothing happened" is the sentence that
 * produces a second debit. Both extend {@link FidezCallFailure}, so one catch block covers the HTTP
 * failures of every method, and both carry the status and the raw body.
 *
 * <p><b>No HTTP answer at all is a failure of the SAME family.</b> When a call gets no answer - the
 * connection is refused, the notary does not answer before the timeout, or the connection breaks
 * while the answer is being read - the method throws {@link FidezTransportFailureException}, also a
 * {@link FidezCallFailure}, carrying the original {@code IOException} as its cause and a
 * machine-readable {@link TransportFailureReason} (TIMEOUT, UNREACHABLE, IO). It used to escape as a
 * bare {@code UncheckedIOException}, outside the family a caller is told to catch, so a caller that
 * followed this contract missed exactly the failure a payment path meets most often. After a TIMEOUT
 * or an IO failure on a write the outcome is as UNKNOWN as after a 5xx.
 *
 * <p><b>The request timeout bounds the WHOLE exchange</b>, from sending the request to the last byte of
 * the body (30 s with the public constructors). The JDK's own request timeout stops counting once the
 * response headers arrive, so a body that stalled after them used to hang the call with no exception at
 * all; now it ends as a TIMEOUT and the exchange is cancelled.
 *
 * <p><b>What this client deliberately CANNOT do</b>, stated so nobody assumes otherwise: it does not
 * amend a mandate, it does not read the chain audit endpoint, it does not verify a signature, it does
 * not retry, it does not persist anything, it does not speak MCP, and it has no notion of a partner
 * account or of authentication - the notary exposes none today.
 */
public final class FidezClient {

    /** Every PEM starts with this, whatever label follows it. The only check there is for a key. */
    private static final String PEM_HEADER_PREFIX = "-----BEGIN";

    /** The per-request deadline every public constructor uses. */
    static final Duration DEFAULT_REQUEST_TIMEOUT = Duration.ofSeconds(30);

    private final URI baseUri;
    private final HttpClient http;
    private final Duration requestTimeout;

    public FidezClient(URI baseUri) {
        this(baseUri, HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build());
    }

    /** The environment variable the constructors without an explicit key read it from. Never argv. */
    public static final String API_KEY_ENV = "FIDEZ_API_KEY";

    /** The notary API key; sent as {@code Authorization: Bearer} on every write and every read of principal
     *  data (not on the public-key read), never logged or echoed. */
    private final String apiKeyOrNull;

    /** Explicit key (FIX 1 of 2026-09-24: the notary refuses every write without one, HTTP 401). */
    public FidezClient(URI baseUri, String apiKey) {
        this(baseUri, HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build(), apiKey);
    }

    /** Reads the key from the environment variable {@value #API_KEY_ENV}. */
    public FidezClient(URI baseUri, HttpClient http) {
        this(baseUri, http, System.getenv(API_KEY_ENV));
    }

    public FidezClient(URI baseUri, HttpClient http, String apiKey) {
        this(baseUri, http, apiKey, DEFAULT_REQUEST_TIMEOUT);
    }

    /** Package-private on purpose: callers get {@link #DEFAULT_REQUEST_TIMEOUT}; tests shorten it so a
     *  stub notary that never answers does not cost 30 seconds per case. */
    FidezClient(URI baseUri, HttpClient http, String apiKey, Duration requestTimeout) {
        this.apiKeyOrNull = apiKey == null || apiKey.isBlank() ? null : apiKey.trim();
        this.baseUri = baseUri;
        this.http = http;
        this.requestTimeout = requestTimeout;
    }

    /**
     * {@code POST /api/mandates}. The request is checked against {@code fidez-mandate-request} before
     * it is sent and the registered mandate against {@code fidez-mandate} when it comes back.
     *
     * @throws FidezRefusedException when the notary refuses the input (a named code, nothing registered)
     * @throws FidezOutcomeUnknownException on any other unexpected status - the mandate may or may not
     *     have been registered
     * @throws FidezUnusableResponseException on a 201 whose body is not a JSON document (cut short,
     *     empty, an HTML page) - the mandate WAS registered, only its answer is unreadable
     * @throws FidezTransportFailureException when no complete HTTP answer arrived (refused, timed out,
     *     broken mid-answer) - see {@link TransportFailureReason} for what is known
     */
    public JsonNode registerMandate(JsonNode mandateRequest) {
        FidezSchemas.requireValid(FidezSchemas.MANDATE_REQUEST, mandateRequest,
                "the mandate registration request this client was about to send");
        HttpResponse<String> response = postJson("/api/mandates", mandateRequest);
        if (response.statusCode() != 201) {
            throw httpFailure(response, "POST /api/mandates", null,
                    "Re-read the mandates of this principal before registering again: a blind "
                            + "re-registration after a write that DID land registers it twice.");
        }
        JsonNode mandate = parseSuccessBody(response, "POST /api/mandates",
                "The mandate WAS registered (HTTP 201), but its answer cannot be read. Re-read the mandates "
                        + "of this principal before registering again: registering it again registers it twice.");
        FidezSchemas.requireValid(FidezSchemas.MANDATE, mandate,
                "the mandate returned by POST /api/mandates");
        return mandate;
    }

    /**
     * {@code POST /api/actions}. Returns the signed acta.
     *
     * <p><b>A FAILING acta is not an error and this method does not treat it as one.</b> An action that
     * violates a rule is WITNESSED: HTTP 201 with a signed acta whose verdicts say FAIL and name the
     * rule. Only an input that is not a well-formed action at all is refused, and that is the
     * exception. Read {@code verdicts} to learn whether the action was within the mandate; read the
     * absence of an exception to learn only that a receipt exists.
     *
     * <p><b>A non-201 is NOT one thing.</b> Only a 4xx is a refusal, and only there is it true that
     * nothing was posted. On any other unexpected status the write may have landed before the answer
     * went wrong, so this method reports the outcome as UNKNOWN and hands back the status, the raw
     * body and the {@code clientActionRef} that was sent - that ref is the key the caller asks the
     * notary with later, and it is the only thing that turns an unknown into a fact without risking a
     * second debit.
     *
     * @throws FidezRefusedException on a 4xx refusal - nothing posted to the ledger, no acta emitted
     * @throws FidezOutcomeUnknownException on any other unexpected status - the action may or may not
     *     have been posted; resolve it by the {@code clientActionRef}, never by a blind retry
     * @throws FidezUnusableResponseException on a 201 whose body is not a JSON document (cut short,
     *     empty, an HTML page) - the acta WAS written; fetch it by re-submitting with the SAME
     *     {@code clientActionRef}
     * @throws FidezTransportFailureException when no complete HTTP answer arrived (refused, timed out,
     *     broken mid-answer) - after TIMEOUT or IO the outcome is UNKNOWN; resolve it by the
     *     {@code clientActionRef}
     */
    public JsonNode submitAction(JsonNode actionEventRequest) {
        FidezSchemas.requireValid(FidezSchemas.ACTION_EVENT_REQUEST, actionEventRequest,
                "the action event this client was about to submit");
        HttpResponse<String> response = postJson("/api/actions", actionEventRequest);
        if (response.statusCode() != 201) {
            JsonNode ref = actionEventRequest.path("clientActionRef");
            String clientActionRef = ref.isTextual() ? ref.asText() : null;
            throw httpFailure(response, "POST /api/actions", clientActionRef,
                    clientActionRef == null
                            ? "This submission carried NO clientActionRef, so there is no key to ask the "
                                    + "notary about afterwards and no safe way to retry it. Send a "
                                    + "clientActionRef on every action, for exactly this moment."
                            : "Ask the notary whether an acta already exists for the clientActionRef this "
                                    + "call sent, and re-submit ONLY if it does not. Re-submitting the same "
                                    + "action with the SAME clientActionRef is safe - the notary answers "
                                    + "with the acta it already wrote; re-submitting it with a NEW one is a "
                                    + "second debit.");
        }
        JsonNode sentRef = actionEventRequest.path("clientActionRef");
        JsonNode acta = parseSuccessBody(response, "POST /api/actions",
                "The acta WAS written (HTTP 201): the action was witnessed, but this client cannot read the "
                        + "acta it got back. "
                        + (sentRef.isTextual()
                                ? "Re-submit the SAME action with the SAME clientActionRef '" + sentRef.asText()
                                        + "' - the notary answers with the acta it already wrote. A NEW "
                                        + "clientActionRef is a second debit."
                                : "This submission carried NO clientActionRef, so there is no key to fetch that "
                                        + "acta by. Do NOT re-submit it: that is a second debit."));
        FidezSchemas.requireValid(FidezSchemas.ACTA, acta, "the acta returned by POST /api/actions");
        return acta;
    }

    /**
     * {@code GET /api/actas/{actaId}} - the same JSON shape the offline verifier CLI reads.
     *
     * <p>Fails with the SAME exception family as the two write methods: a caller should not have to
     * remember which method it called to know what to catch.
     *
     * @throws FidezRefusedException on a 4xx - the notary will not give this acta (404 included)
     * @throws FidezOutcomeUnknownException on any other unexpected status - this call wrote nothing,
     *     so what is unknown is only whether the acta exists
     * @throws FidezUnusableResponseException on a 200 whose body is not a JSON document (cut short,
     *     empty, a proxy's HTML page) - this call wrote nothing
     * @throws FidezTransportFailureException when no complete HTTP answer arrived (refused, timed out,
     *     broken mid-answer) - this call wrote nothing
     */
    public JsonNode getActa(String actaId) {
        HttpResponse<String> response = getAuthenticated("/api/actas/" + actaId);
        if (response.statusCode() != 200) {
            throw httpFailure(response, "GET /api/actas/" + actaId, null,
                    "This call is a READ and wrote nothing, so no ledger state is in doubt: only "
                            + "whether the acta exists is unknown. Read it again once the notary answers.");
        }
        JsonNode acta = parseSuccessBody(response, "GET /api/actas/" + actaId,
                "This call is a READ and wrote nothing, so no ledger state is in doubt. Read it again, and "
                        + "check that the base URL points at the notary and not at a proxy.");
        FidezSchemas.requireValid(FidezSchemas.ACTA, acta, "the acta returned by GET /api/actas/" + actaId);
        return acta;
    }

    /**
     * {@code GET /api/notary/public-key} - the PEM the offline verifier is handed alongside an acta.
     *
     * <p>The body is checked to actually BE a PEM before it is returned. Pointed at something that is
     * not the notary, this method used to hand back whatever arrived - a JSON fragment typed as a
     * public key, which then fails much later, somewhere unrelated, as a signature that does not
     * verify. There is no schema for this endpoint (it answers {@code text/plain}), so the check is
     * the PEM header itself.
     *
     * @throws FidezRefusedException on a 4xx - the key was not obtained
     * @throws FidezOutcomeUnknownException on any other unexpected status - the key was not obtained
     * @throws FidezUnusableResponseException when the endpoint answers 200 with something that is not
     *     a PEM at all
     * @throws FidezTransportFailureException when no complete HTTP answer arrived (refused, timed out,
     *     broken mid-answer) - this call wrote nothing
     */
    public String notaryPublicKeyPem() {
        HttpResponse<String> response = get("/api/notary/public-key", HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() != 200) {
            throw httpFailure(response, "GET /api/notary/public-key", null,
                    "This call is a READ and wrote nothing; the key was simply not obtained. Do NOT fall "
                            + "back to a cached or hand-made key to verify an acta.");
        }
        String body = response.body();
        if (body == null || !body.stripLeading().startsWith(PEM_HEADER_PREFIX)) {
            throw new FidezUnusableResponseException("GET /api/notary/public-key answered HTTP 200 with "
                    + "something that is not a PEM public key (it does not start with " + PEM_HEADER_PREFIX
                    + "). This is what a request to the wrong host looks like, and returning it as a key "
                    + "turns into a signature that does not verify, much later and somewhere unrelated. "
                    + "What came back instead: " + preview(body),
                    response.statusCode(), body);
        }
        return body;
    }

    /** True once the notary answers its public-key endpoint. Used to wait for a just-started server. */
    public boolean isUp() {
        try {
            return get("/api/notary/public-key", HttpResponse.BodyHandlers.discarding()).statusCode() == 200;
        } catch (RuntimeException e) {
            return false;
        }
    }

    /**
     * The one place a non-success status becomes an exception, so that every method says the same
     * thing about the same status.
     *
     * <p><b>The split is the point.</b> A 4xx means the notary read the request and refused it: that
     * is the ONLY family where "nothing was posted to the ledger and no acta exists" is a fact this
     * client knows. Every other unexpected status - a 2xx that is not the success status, a redirect,
     * a 5xx, a gateway timeout - leaves the outcome genuinely UNKNOWN, and a client for a system that
     * moves money must say unknown rather than guess the comfortable answer.
     *
     * @param howToResolveUnknown what the CALLER should do about an unknown outcome; it goes in the
     *     message because an exception that reports an unknown without saying how to resolve it just
     *     moves the decision to whoever is least equipped to make it
     */
    private FidezCallFailure httpFailure(HttpResponse<String> response, String what,
                                         String clientActionRefOrNull, String howToResolveUnknown) {
        int status = response.statusCode();
        boolean refused = status >= 400 && status < 500;
        return refused
                ? refusal(response, what)
                : new FidezOutcomeUnknownException(what, status, parseCode(response.body()),
                        response.body(), clientActionRefOrNull, howToResolveUnknown);
    }

    /** The refusal code the notary named, or {@code UNPARSEABLE_REFUSAL} when the body is not one. */
    private String parseCode(String body) {
        try {
            JsonNode parsed = FidezSchemas.parse(body);
            return FidezSchemas.violations(FidezSchemas.INGEST_REFUSAL, parsed).isEmpty()
                    ? parsed.get("code").asText()
                    : "UNPARSEABLE_REFUSAL";
        } catch (RuntimeException e) {
            return "UNPARSEABLE_REFUSAL";
        }
    }

    private static String preview(String body) {
        if (body == null) {
            return "(no body)";
        }
        return body.length() <= 300 ? body : body.substring(0, 300) + "... (truncated)";
    }

    /**
     * The body of a SUCCESS status as JSON, or a {@link FidezUnusableResponseException} when it is not a
     * JSON document at all: cut short (a body with no Content-Length ends when the connection closes, so a
     * truncated one arrives as a complete answer), empty, or a proxy's HTML page. It used to escape as a
     * bare {@code UncheckedIOException}, outside the family, and on a write that comes AFTER the 201.
     * A body that parses but has the wrong shape is NOT caught here: that stays a
     * {@code FidezSchemaViolation}, raised by the caller's schema check.
     *
     * @param whatTheStatusMeans what the success status already proves (a write landed, or nothing was
     *     written) and how to resolve it; it goes in the message
     */
    private JsonNode parseSuccessBody(HttpResponse<String> response, String what, String whatTheStatusMeans) {
        String body = response.body();
        JsonNode parsed;
        try {
            parsed = FidezSchemas.parse(body);
        } catch (UncheckedIOException e) {
            throw unusableSuccessBody(response, what, "is not parseable JSON", whatTheStatusMeans, e);
        }
        if (parsed == null || parsed.isMissingNode()) {
            throw unusableSuccessBody(response, what, "is empty", whatTheStatusMeans, null);
        }
        return parsed;
    }

    private static FidezUnusableResponseException unusableSuccessBody(HttpResponse<String> response, String what,
            String whatIsWrong, String whatTheStatusMeans, Throwable causeOrNull) {
        return new FidezUnusableResponseException(what + " answered HTTP " + response.statusCode()
                + " but the body " + whatIsWrong + ". " + whatTheStatusMeans + " Raw body: " + preview(response.body()),
                response.statusCode(), response.body(), causeOrNull);
    }

    private FidezRefusedException refusal(HttpResponse<String> response, String what) {
        String code = "UNPARSEABLE_REFUSAL";
        String message = response.body();
        try {
            JsonNode body = FidezSchemas.parse(response.body());
            // A refusal that does not match the refusal schema is itself a finding, so surface the
            // violations rather than guessing at the fields.
            java.util.List<String> violations =
                    FidezSchemas.violations(FidezSchemas.INGEST_REFUSAL, body);
            if (violations.isEmpty()) {
                code = body.get("code").asText();
                message = body.get("message").asText();
            } else {
                message = response.body() + " [does not match " + FidezSchemas.INGEST_REFUSAL + ": "
                        + String.join("; ", violations) + "]";
            }
        } catch (RuntimeException e) {
            // keep the raw body in the message
        }
        return new FidezRefusedException(what, response.statusCode(), code, message, response.body());
    }

    private HttpResponse<String> postJson(String path, JsonNode body) {
        if (apiKeyOrNull == null) {
            throw new FidezMissingCredentialException("POST " + path);
        }
        HttpRequest request = HttpRequest.newBuilder(baseUri.resolve(path))
                .header("Authorization", "Bearer " + apiKeyOrNull)
                .header("Content-Type", "application/json")
                .timeout(requestTimeout)
                .POST(HttpRequest.BodyPublishers.ofString(body.toString()))
                .build();
        return send(request, HttpResponse.BodyHandlers.ofString());
    }

    /** Reads of principal data (ROUND 2 of 2026-09-24): the notary answers only the key's own principal,
     *  401 without a key, so a keyless client fails here, before the wire, exactly like a keyless write. */
    private HttpResponse<String> getAuthenticated(String path) {
        if (apiKeyOrNull == null) {
            throw new FidezMissingCredentialException("GET " + path);
        }
        HttpRequest request = HttpRequest.newBuilder(baseUri.resolve(path))
                .header("Authorization", "Bearer " + apiKeyOrNull)
                .timeout(requestTimeout)
                .GET()
                .build();
        return send(request, HttpResponse.BodyHandlers.ofString());
    }

    private <T> HttpResponse<T> get(String path, HttpResponse.BodyHandler<T> handler) {
        HttpRequest request = HttpRequest.newBuilder(baseUri.resolve(path))
                .timeout(requestTimeout)
                .GET()
                .build();
        return send(request, handler);
    }

    /**
     * One deadline, {@link #requestTimeout}, for the WHOLE exchange: request, headers AND body. The JDK
     * request timeout alone stops counting when the headers arrive, so a body that stalls after them
     * would hang this call with no exception at all. On the deadline the exchange is cancelled and the
     * call fails as a TIMEOUT.
     */
    private <T> HttpResponse<T> send(HttpRequest request, HttpResponse.BodyHandler<T> handler) {
        CompletableFuture<HttpResponse<T>> exchange = http.sendAsync(request, handler);
        try {
            return exchange.get(requestTimeout.toNanos(), TimeUnit.NANOSECONDS);
        } catch (TimeoutException e) {
            exchange.cancel(true);
            throw transportFailure(request, new HttpTimeoutException("no complete answer (headers and body) "
                    + "within the " + requestTimeout.toMillis() + " ms request timeout"));
        } catch (ExecutionException e) {
            Throwable failure = e.getCause();
            if (failure instanceof IllegalArgumentException || failure instanceof SecurityException) {
                // HttpClient.send rethrows these two as themselves, not as an IOException; so does this client.
                throw (RuntimeException) failure;
            }
            // Every other failure of the exchange means no usable HTTP answer arrived. It stays in the
            // FidezCallFailure family so the one catch block the contract documents also covers it.
            throw transportFailure(request, failure instanceof IOException io ? io : new IOException(failure));
        } catch (InterruptedException e) {
            exchange.cancel(true);
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted while calling " + request.uri(), e);
        }
    }

    private static FidezTransportFailureException transportFailure(HttpRequest request, IOException e) {
        return new FidezTransportFailureException(request.method() + " " + request.uri().getPath(),
                request.uri(), classify(e), e);
    }

    /**
     * The reason a caller can act on, from the transport exception. A connect timeout is also an
     * {@code HttpTimeoutException}, so it is a TIMEOUT. Anything not recognised is IO - never
     * UNREACHABLE, because UNREACHABLE is the one reason that says no connection was established.
     */
    static TransportFailureReason classify(IOException e) {
        if (e instanceof HttpTimeoutException) {
            return TransportFailureReason.TIMEOUT;
        }
        if (e instanceof ConnectException || e instanceof UnknownHostException
                || e instanceof NoRouteToHostException) {
            return TransportFailureReason.UNREACHABLE;
        }
        return TransportFailureReason.IO;
    }

    /** Convenience: a mutable JSON object to build a request in, without dragging in a DTO layer. */
    public static ObjectNode object() {
        return FidezSchemas.mapper().createObjectNode();
    }

    /** A write attempted with no API key: refused CLIENT-SIDE, before any network call. */
    public static final class FidezMissingCredentialException extends IllegalStateException {

        private static final long serialVersionUID = 1L;

        FidezMissingCredentialException(String what) {
            super(what + " was not sent: this client has no API key. Pass it to the FidezClient constructor or "
                    + "set the environment variable " + API_KEY_ENV + ". The notary refuses every "
                    + "write, and every read of principal data, without one (HTTP 401).");
        }
    }

    /**
     * The ways a call to the notary fails once it has been sent - whichever of the methods was called -
     * EXCEPT the few named at the end of this comment, which are not in this family. Catch this to handle
     * the failures of the call; catch a subtype to act on WHAT IS KNOWN, which is the distinction that
     * decides whether a retry is safe:
     * <ul>
     *   <li>{@link FidezRefusedException} - a 4xx: nothing posted, no acta.</li>
     *   <li>{@link FidezOutcomeUnknownException} - any other unexpected status: outcome unknown.</li>
     *   <li>{@link FidezUnusableResponseException} - the success status with a body that is unusable.</li>
     *   <li>{@link FidezTransportFailureException} - NO HTTP answer at all (connection refused, timed
     *       out, broken mid-answer), with a machine-readable {@link TransportFailureReason};
     *       {@link #httpStatus()} is {@link FidezTransportFailureException#NO_HTTP_STATUS}, the body is
     *       {@code null}, and the cause is the original {@code IOException}.</li>
     * </ul>
     * The first three always carry the status and the RAW body.
     *
     * <p><b>Not in this family</b>, stated so nobody assumes otherwise:
     * <ul>
     *   <li>{@code FidezSchemas.FidezSchemaViolation} - a request that does not conform (thrown before
     *       anything is sent), or a success answer that PARSES but has the wrong shape: that is the
     *       contract being broken, not the call failing. On a write that answered 201, the write landed.</li>
     *   <li>{@link FidezMissingCredentialException} - no API key; the call never reaches the wire.</li>
     *   <li>{@code IllegalStateException} - the calling thread was interrupted while waiting; the exchange
     *       is cancelled, and on a write the outcome is UNKNOWN.</li>
     *   <li>{@code IllegalArgumentException} - an argument that cannot form a request (for example an
     *       {@code actaId} that is not valid in a URI path); nothing is sent.</li>
     * </ul>
     */
    public abstract static class FidezCallFailure extends RuntimeException {

        private static final long serialVersionUID = 1L;

        private final int httpStatus;
        private final String code;
        private final String responseBody;

        FidezCallFailure(String message, int httpStatus, String code, String responseBody) {
            this(message, httpStatus, code, responseBody, null);
        }

        FidezCallFailure(String message, int httpStatus, String code, String responseBody, Throwable cause) {
            super(message, cause);
            this.httpStatus = httpStatus;
            this.code = code;
            this.responseBody = responseBody;
        }

        public int httpStatus() {
            return httpStatus;
        }

        /** The refusal code the notary named, or {@code UNPARSEABLE_REFUSAL} when it named none;
         *  {@code TRANSPORT_<reason>} when there was no HTTP answer at all. */
        public String code() {
            return code;
        }

        /** The response body exactly as it came off the wire, so nobody has to re-parse the message. */
        public String responseBody() {
            return responseBody;
        }
    }

    /**
     * The notary refused the input: a named code, nothing posted to the ledger, NO acta emitted. This
     * is categorically different from an acta whose verdicts say FAIL, which IS a receipt.
     *
     * <p><b>Only a 4xx produces this.</b> The "nothing was posted" sentence is a claim about the
     * ledger, and it is only true when the notary rejected the request before acting on it. It used to
     * be attached to every non-201, including 5xx - which is the one status where it can be exactly
     * backwards, and where believing it produces a second debit.
     */
    public static final class FidezRefusedException extends FidezCallFailure {

        private static final long serialVersionUID = 1L;

        FidezRefusedException(String what, int httpStatus, String code, String message, String body) {
            super(what + " was REFUSED with HTTP " + httpStatus + " " + code + ": " + message
                    + " (a 4xx: the notary read this request and rejected it, so nothing was posted to "
                    + "the ledger and no acta exists)", httpStatus, code, body);
        }
    }

    /**
     * The notary answered a status this client does not model, and the outcome is genuinely UNKNOWN.
     *
     * <p>This is the honest answer to a 500, a 502, a redirect, or a 2xx that is not the documented
     * success status: the write may have landed and the answer gone wrong afterwards. The exception
     * carries the status, the raw body and the {@code clientActionRef} that was sent, because those
     * three are what a caller needs to turn the unknown into a fact - ask the notary about the ref -
     * instead of guessing with a retry.
     */
    public static final class FidezOutcomeUnknownException extends FidezCallFailure {

        private static final long serialVersionUID = 1L;

        private final String clientActionRef;

        FidezOutcomeUnknownException(String what, int httpStatus, String code, String body,
                                     String clientActionRefOrNull, String howToResolve) {
            super(what + " returned HTTP " + httpStatus + " and the OUTCOME IS UNKNOWN: only a 4xx is a "
                    + "refusal, so on this status the notary MAY OR MAY NOT have acted. Do not retry "
                    + "blindly - a retry after a write that DID land is how one payment becomes two. "
                    + howToResolve
                    + (clientActionRefOrNull == null
                            ? "" : " clientActionRef sent: '" + clientActionRefOrNull + "'.")
                    + " Raw body: " + preview(body), httpStatus, code, body);
            this.clientActionRef = clientActionRefOrNull;
        }

        /** The idempotency key this call SENT, or {@code null} if the call carried none. */
        public String clientActionRef() {
            return clientActionRef;
        }
    }

    /**
     * The call succeeded at the HTTP level and the body is not usable as what the endpoint promises -
     * a public-key endpoint answering JSON, for instance. Returning it would push the failure to
     * whoever later tries to verify a signature with it.
     */
    public static final class FidezUnusableResponseException extends FidezCallFailure {

        private static final long serialVersionUID = 1L;

        FidezUnusableResponseException(String message, int httpStatus, String body) {
            super(message, httpStatus, "UNUSABLE_RESPONSE", body);
        }

        /** With the parse failure attached, when the body could not be read as JSON at all. */
        FidezUnusableResponseException(String message, int httpStatus, String body, Throwable causeOrNull) {
            super(message, httpStatus, "UNUSABLE_RESPONSE", body, causeOrNull);
        }
    }

    /** Why a call got no HTTP answer at all: the machine-readable half of a {@link FidezTransportFailureException}. */
    public enum TransportFailureReason {
        /** The notary did not answer before a deadline: the connection was not established within the
         *  connect timeout, or the request went out and no COMPLETE answer (headers and body) arrived
         *  within the request timeout. On a write the outcome is UNKNOWN. */
        TIMEOUT,
        /** No connection was established for this call: refused, unknown host, no route to host. */
        UNREACHABLE,
        /** The connection broke during the exchange (reset, closed early, a body shorter than announced),
         *  or any transport error not recognised as the other two. On a write the outcome is UNKNOWN. */
        IO
    }

    /**
     * The call got NO usable HTTP answer; {@link #reason()} says which way. The original
     * {@code IOException} is the {@linkplain #getCause() cause}; there is no status and no body.
     *
     * <p>It is a {@link FidezCallFailure} so the one catch block the contract tells callers to write
     * catches it too. Until 2026-09-25 it escaped as a bare {@code UncheckedIOException}, so a caller
     * that wired a Fidez call into a payment path and caught only {@code FidezCallFailure} would have
     * let a timeout abort a payment that nobody decided to stop.
     *
     * <p>What to DO about it (proceed, hold, stop) is the caller's policy, not this client's. What this
     * client states is only what it knows: after a TIMEOUT or IO failure on a write the notary may or
     * may not have acted, so resolve it by the {@code clientActionRef} that was sent - never with a new one.
     */
    public static final class FidezTransportFailureException extends FidezCallFailure {

        private static final long serialVersionUID = 1L;

        /** The {@link #httpStatus()} of a call that got no HTTP answer. */
        public static final int NO_HTTP_STATUS = -1;

        private final TransportFailureReason reason;

        FidezTransportFailureException(String what, URI uri, TransportFailureReason reason, IOException cause) {
            super(what + " got NO HTTP answer (" + reason + ") from " + uri + ": " + cause + ". "
                    + (reason == TransportFailureReason.UNREACHABLE
                            ? "No connection was established for this call. "
                            : "If this was a write, the notary MAY OR MAY NOT have acted: the OUTCOME IS "
                                    + "UNKNOWN. Resolve it by the clientActionRef the call sent. ")
                    + "Re-submit only with the SAME clientActionRef - a NEW one is a second debit.",
                    NO_HTTP_STATUS, "TRANSPORT_" + reason.name(), null, cause);
            this.reason = reason;
        }

        /** TIMEOUT, UNREACHABLE or IO. Switch on this, never on the message. */
        public TransportFailureReason reason() {
            return reason;
        }
    }
}
