package com.agentnotary.app.mandate;

import com.agentnotary.app.auth.ApiKeyAuthFilter;
import com.agentnotary.app.ingest.IngestController;
import com.agentnotary.app.ingest.IngestRefusedException;
import com.agentnotary.core.mandate.MandateRegistry;
import com.agentnotary.core.model.Mandate;
import com.agentnotary.core.model.MandateRequest;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestAttribute;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * Mandate registration and amendment (ACTA-SPEC-v0.md section 2). Immutable, versioned.
 *
 * <p><b>FIXED 2026-09-20 (open-list item R3 of the 2026-09-19 verification, its rows 41 and 42).</b>
 * The two input refusals on this path threw a {@code ResponseStatusException}, whose reason Spring
 * hides by default ({@code server.error.include-message=never}), so the wire carried the bare
 * {@code {"timestamp","status","error","path"}} body and the refusal NAME - INGEST_FIELD_MALFORMED,
 * or the privacy code - never reached the client. They now throw the same
 * {@link IngestRefusedException} the action path uses, and {@link #onRefused} answers with the same
 * {@link IngestController.IngestRefusal} {@code {code, message}} body, so both endpoints refuse in
 * one shape. The 404 and the backdated-amendment 400 keep their {@code ResponseStatusException}:
 * they are not input refusals and have no code of their own. Exception (round-3 gate A1, 2026-09-24): over
 * HTTP, amending an id the key does not own - missing or another principal's - is refused with the
 * {@code 404 MANDATE_NOT_FOUND} {@code {code, message}} body, identical for both cases.
 */
@RestController
public class MandateController {

    private final MandateRegistry registry;

    public MandateController(MandateRegistry registry) {
        this.registry = registry;
    }

    /**
     * {@code POST /api/mandates} (FIX 1 of 2026-09-24). The request arrives only through
     * {@code ApiKeyAuthFilter}, which has already refused (401) a missing or unknown key. Order: input
     * refusals (400) first, so a malformed or personal-data field is named the same way for every caller;
     * then the key-to-principal binding (403); then registration.
     */
    @PostMapping("/api/mandates")
    @ResponseStatus(HttpStatus.CREATED)
    public Mandate registerAuthenticated(@RequestBody MandateRequest request,
                                         @RequestAttribute(ApiKeyAuthFilter.AUTHENTICATED_PRINCIPAL) String principal) {
        refuseIfAnyStringIsMalformed(request);
        refuseIfPrincipalLooksLikePersonalData(request);
        ApiKeyAuthFilter.requireBound(principal, request.principalId());
        return register(request);
    }

    /** In-process registration with every input refusal and NO key binding. Not mapped to HTTP since
     *  2026-09-24 (the mapped method above is); kept for the in-process tests that exercise the refusals. */
    public Mandate register(MandateRequest request) {
        refuseIfAnyStringIsMalformed(request);
        refuseIfPrincipalLooksLikePersonalData(request);
        try {
            return registry.register(request);
        } catch (IllegalArgumentException e) {
            // Four-controls Run 2: MANDATE_ROLLING_WINDOW_INVALID is a named client mistake -> 400, as amend.
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    /**
     * @throws ResponseStatusException {@code 400} when the amendment is BACKDATED (open item O7). It has
     *         to be a 400 and not a 500: a backdated amendment is a client mistake with a named,
     *         actionable reason, and a 500 would tell an integrator the notary is broken. Before
     *         2026-09-17 20:25 a backdated amendment was silently ACCEPTED and produced two mandate
     *         versions valid at once.
     */
    @PostMapping("/api/mandates/{mandateId}/amend")
    public Mandate amendAuthenticated(@PathVariable String mandateId, @RequestBody MandateRequest request,
                                      @RequestAttribute(ApiKeyAuthFilter.AUTHENTICATED_PRINCIPAL) String principal) {
        refuseIfAnyStringIsMalformed(request);
        refuseIfPrincipalLooksLikePersonalData(request);
        // Both the principal the new version names AND the principal of the mandate being amended must be
        // the key's: before 2026-09-24 any caller could amend any mandate and even hand it to another principal.
        ApiKeyAuthFilter.requireBound(principal, request.principalId());
        // Round-3 gate of 2026-09-24, action A1: another principal's mandate answers EXACTLY like an id that does not
        // exist (the same 404 MANDATE_NOT_FOUND body, from one factory). It used to be 403 PRINCIPAL_NOT_BOUND while a
        // missing id was 404, so the status told any key holder whether the id exists. Checked before registry.amend,
        // so a backdated amendment of a foreign mandate is not a 400 either (a missing id is a 404 before that check).
        if (!ownedBy(mandateId, principal)) {
            throw amendTargetNotFound();
        }
        return amend(mandateId, request);
    }

    /** The one amend refusal for "no such id" and "another principal's id"; echoes no id, so the bytes are equal. */
    private static IngestRefusedException amendTargetNotFound() {
        return new IngestRefusedException(IngestController.MANDATE_NOT_FOUND, IngestController.MANDATE_NOT_FOUND
                + ": no mandate with this id is registered for this API key. Nothing was amended.", 404);
    }

    /** In-process amendment with every input refusal and NO key binding; not mapped to HTTP since 2026-09-24. */
    public Mandate amend(String mandateId, MandateRequest request) {
        refuseIfAnyStringIsMalformed(request);
        refuseIfPrincipalLooksLikePersonalData(request);
        try {
            return registry.amend(mandateId, request);
        } catch (java.util.NoSuchElementException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, e.getMessage());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    /**
     * Finding N3 (2026-09-19), applied at REGISTRATION as well as at action ingest: every string a mandate
     * carries (principal, agent, each currency, each allow/deny entry) is copied into the signed facts of
     * every acta that mandate governs, and the canonical form now REFUSES a string that is not well-formed
     * UTF-16. Without this guard a mandate holding one unpaired surrogate would turn every action under
     * it into an HTTP 500 from inside the builder; with it the mistake is a {@code 400} with a name, at
     * the one request that made it.
     */
    static void refuseIfAnyStringIsMalformed(MandateRequest request) {
        refuseAnyNullEntry(request);
        refuseIfMalformed("principalId", request.principalId());
        refuseIfMalformed("agentId", request.agentId());
        refuseAnyMalformed("allowedCurrencies", request.allowedCurrencies());
        refuseAnyMalformed("counterpartyAllowList", request.counterpartyAllowList());
        refuseAnyMalformed("counterpartyDenyList", request.counterpartyDenyList());
    }

    /** Third gate of 2026-09-25, action A4: a {@code null} list entry was a 500 that had already used up a mandate id
     *  ({@code MandateRegistry.register} takes the id, then copies the lists, and the copy throws). It is now this 400,
     *  in the API's refusal shape, before the registry is touched, at registration and at amendment. */
    private static void refuseAnyNullEntry(MandateRequest request) {
        java.util.Map<String, java.util.Set<String>> lists = new java.util.LinkedHashMap<>();
        lists.put("allowedCurrencies", request.allowedCurrencies());
        lists.put("counterpartyAllowList", request.counterpartyAllowList());
        lists.put("counterpartyDenyList", request.counterpartyDenyList());
        lists.put("approverAllowList", request.approverAllowList());
        lists.forEach((fieldName, values) -> {
            if (values != null && values.stream().anyMatch(java.util.Objects::isNull)) {
                throw new IngestRefusedException(com.agentnotary.app.acta.ActaStore.INGEST_FIELD_MALFORMED,
                        "INGEST_FIELD_MALFORMED: " + fieldName + " contains a null entry; every entry must be a "
                                + "string. Nothing was registered or amended.");
            }
        });
    }

    private static void refuseAnyMalformed(String fieldName, java.util.Set<String> valuesOrNull) {
        if (valuesOrNull != null) {
            for (String v : valuesOrNull) {
                refuseIfMalformed(fieldName, v);
            }
        }
    }

    private static void refuseIfMalformed(String fieldName, String valueOrNull) {
        if (!com.agentnotary.core.acta.ActaCanonical.isWellFormedUtf16(valueOrNull)) {
            throw new IngestRefusedException(com.agentnotary.app.acta.ActaStore.INGEST_FIELD_MALFORMED,
                    "INGEST_FIELD_MALFORMED: " + fieldName + " contains an unpaired UTF-16 surrogate and is not a "
                            + "well-formed string; the canonical form refuses it ("
                            + com.agentnotary.core.acta.ActaCanonical.MALFORMED_STRING_CODE + "). Nothing was registered.");
        }
    }

    /** PRIVACY-DESIGN change C2 / ACTION A9, applied at REGISTRATION as well as at ingest: a principal id
     *  that is really an e-mail, an IBAN or a card number would otherwise be copied into the ledger
     *  account key of every acta that mandate ever governs. */
    private static void refuseIfPrincipalLooksLikePersonalData(MandateRequest request) {
        String reason = com.agentnotary.app.ingest.IdentifierPrivacyGuard
                .refusalReasonOrNull("principalId", request.principalId());
        if (reason != null) {
            throw new IngestRefusedException(
                    com.agentnotary.app.ingest.IdentifierPrivacyGuard.REFUSAL_CODE, reason);
        }
        refuseAnyListEntryThatLooksLikePersonalData("counterpartyAllowList", request.counterpartyAllowList());
        refuseAnyListEntryThatLooksLikePersonalData("counterpartyDenyList", request.counterpartyDenyList());
        refuseAnyListEntryThatLooksLikePersonalData("approverAllowList", request.approverAllowList());
    }

    /**
     * FIX 2026-09-24 (owner authorisation 15:46; verifier finding 7 of
     * _verifier-fidez-trust-pitch-synthesis-gate-2026-09-24.md): the SAME guard now screens every entry of the
     * mandate lists, at registration AND at amendment (both call this method). Before, an IBAN and an e-mail in
     * the allow-list were accepted with 201 and sealed verbatim into the mandateSnapshot of every acta the
     * mandate governs. The guard's shapes are NOT widened here (e-mail, IBAN, card only).
     *
     * <p>The position is the entry's index in the list SORTED in natural string order: the JSON decoder
     * gives the controller an unordered {@code Set}, so the order the client sent is not recoverable, and a
     * sorted index is the one a client can re-derive. The refusal names field, position and rule, never the
     * value. The first violating entry refuses the whole request; nothing is registered.
     */
    private static void refuseAnyListEntryThatLooksLikePersonalData(String fieldName, java.util.Set<String> entries) {
        if (entries == null || entries.isEmpty()) {
            return;
        }
        List<String> sorted = entries.stream().filter(java.util.Objects::nonNull).sorted().toList();
        for (int i = 0; i < sorted.size(); i++) {
            String reason = com.agentnotary.app.ingest.IdentifierPrivacyGuard.refusalReasonOrNull(
                    fieldName + "[" + i + "] (index in the list sorted in natural string order)", sorted.get(i));
            if (reason != null) {
                throw new IngestRefusedException(
                        com.agentnotary.app.ingest.IdentifierPrivacyGuard.REFUSAL_CODE, reason);
            }
        }
    }

    /** The refusal a client sees on THIS path, in the exact shape {@code /api/actions} uses: a
     *  value-free {@code code} it can branch on, plus the reason in words. A controller-local
     *  handler is required - {@code IngestController}'s handler only covers its own controller. */
    @ExceptionHandler(IngestRefusedException.class)
    public ResponseEntity<IngestController.IngestRefusal> onRefused(IngestRefusedException e) {
        return ResponseEntity.status(e.httpStatus())
                .body(new IngestController.IngestRefusal(e.code(), e.getMessage()));
    }

    /** ROUND 2 of 2026-09-24 (owner's third fix): the mandate reads require the caller's API key and answer
     *  only for the key's own mandates. Another principal's mandate answers exactly like an id that does not
     *  exist (404 with this one reason text, or an empty version list). That does NOT make ids unguessable: they
     *  come from one global counter ({@code mandate-N}, {@code MandateRegistry}), so a key holder's own
     *  registration reveals how many ids were issued - an upper bound on registrations, since a registration that
     *  fails after the counter moved still uses one up - and that every lower id was ISSUED, not that it exists or
     *  belongs to anyone (README, Limits: known
     *  residual; opaque or random ids are the fix under consideration). */
    static final String NO_SUCH_MANDATE = "No such mandate for this API key";

    private boolean ownedBy(String mandateId, String principal) {
        return principal != null && registry.latest(mandateId)
                .map(Mandate::principalId).filter(principal::equals).isPresent();
    }

    @GetMapping("/api/mandates/{mandateId}")
    public Mandate latest(@PathVariable String mandateId,
                          @RequestAttribute(ApiKeyAuthFilter.AUTHENTICATED_PRINCIPAL) String principal) {
        return registry.latest(mandateId)
                .filter(m -> ownedBy(mandateId, principal))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, NO_SUCH_MANDATE));
    }

    @GetMapping("/api/mandates/{mandateId}/versions/{version}")
    public Mandate version(@PathVariable String mandateId, @PathVariable int version,
                           @RequestAttribute(ApiKeyAuthFilter.AUTHENTICATED_PRINCIPAL) String principal) {
        return registry.findVersion(mandateId, version)
                .filter(m -> ownedBy(mandateId, principal))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, NO_SUCH_MANDATE));
    }

    @GetMapping("/api/mandates/{mandateId}/versions")
    public List<Mandate> versions(@PathVariable String mandateId,
                                  @RequestAttribute(ApiKeyAuthFilter.AUTHENTICATED_PRINCIPAL) String principal) {
        return ownedBy(mandateId, principal) ? registry.allVersions(mandateId) : List.of();
    }
}
