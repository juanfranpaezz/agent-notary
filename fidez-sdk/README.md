# Fidez SDK — the schema set, and the check that it still describes reality

This module holds three things: the JSON Schemas for every document the notary puts on the wire, one
validator, and a thin replay client. It is the only place a client integrator has to read.

Acta format described by `schemas/current`: **`agent-notary-acta/v4`**.
That line is not maintained by hand — see *Why the directory is called `current`* below.

## Where the schemas live, and why the directories are named that way

```
schemas/current/          the set for the format this build emits RIGHT NOW   (12 documents)
schemas/frozen/acta-v3/   the set as it stood for acta format v3, never edited again
```

The directory used to be called `schemas/v0`. On 2026-09-22 it still said `v0` while describing
`agent-notary-acta/v3` documents, and the code had already moved to `v4` — a name that was a claim
about a version nobody was maintaining, and it was wrong five days after it was written.

`current` cannot go stale, because it is not a claim about a number: it says "whatever this build
emits", which is true by construction. The version itself is pinned **mechanically**, in two places
that a human cannot forget to update:

1. `schemas/current/fidez-acta.schema.json` pins `actaFormatVersion` with `const`.
2. `EmittedActaSchemaLiveConformanceTest.theSchemaSetPinsTheVersionThisBuildSigns` compares that
   `const` with `ActaCanonical.ACTA_FORMAT_VERSION` and fails the build if they differ.

So the next format bump cannot leave this directory describing the old format: the build goes red
naming `actaFormatVersion`. When a format is superseded, the old set is copied to
`schemas/frozen/acta-<old version>/` and never touched again — a holder may present a v3 acta years
from now, and the SDK still has to be able to read it. Frozen names carry a version on purpose:
they describe something that genuinely stopped moving.

## The two checks, and the difference between them

**`EmittedActaSchemaLiveConformanceTest` (notary-app) — the one that matters.** It boots the
application, registers a mandate, submits four actions over real HTTP, reads an acta back, provokes
one refusal, and validates every response — and every request body the notary accepted — against
`schemas/current`. Nothing is read from disk. If the product changes shape by one field, this is red
and the failure names the field.

**`EmittedArtifactSchemaConformanceTest` (this module) — the smaller one.** It validates the STORED
historical corpus (`demo/output/*.json`, the two 2026-09-22 branch fixtures) against
`schemas/frozen/acta-v3`. That is a real guarantee, but a narrow one: it says a saved file still
matches a saved schema.

**The distinction is not academic — it was measured.** Until 2026-09-22 the stored check was the only
one, and its own comment claimed it would catch the next format bump. That evening the format was
bumped `v3 -> v4`, three fields were added inside the signed facts, and it stayed green, because
nobody had touched a fixture. A check over saved artifacts can only ever see a fixture drift from a
schema; the product drifting from both is invisible to it.

## The twelve documents

Four root wire documents — `fidez-acta`, `fidez-mandate`, `fidez-mandate-request`,
`fidez-action-event-request`; one error document — `fidez-ingest-refusal`; seven reusable parts —
`fidez-mandate-snapshot`, `fidez-action-event-core`, `fidez-ledger-effect`,
`fidez-ledger-account-ref`, `fidez-verdict`, `fidez-rail-confirmation`, `fidez-human-approval`.

Two strictnesses are load-bearing and must not be relaxed: `additionalProperties: false` everywhere
(an added field fails the build) and format assertions ON (a `"format": "date-time"` really rejects a
bad timestamp instead of merely annotating it).

**One trap for integrators.** The approval object on a REQUEST is not the approval object on an ACTA.
The request carries `approvalSignature`; the acta carries `approvalSignatureBase64`. They were the
same document until v4 added the signature, and `fidez-action-event-request` now describes the
request-side shape inline rather than pointing at `fidez-human-approval`.

## Using it

```java
List<String> violations = FidezSchemas.violations(FidezSchemas.ACTA, actaJsonNode);   // empty = valid
FidezSchemas.requireValid(FidezSchemas.ACTA, actaJsonNode, "the acta POST /api/actions returned");
List<String> old = FidezSchemas.violationsAgainstFrozenV3(FidezSchemas.ACTA, archivedActa);
```

`FidezClient` and `FidezReplayCli` are a thin ingest/replay client over `java.net.http` — no
framework, no configuration system. There is deliberately **no MCP protocol layer** here: not built,
not stubbed, not designed.

**What to catch.** The failures of a call that was sent are a `FidezClient.FidezCallFailure`, except
the few named in the next paragraph: `FidezRefusedException` (a 4xx: nothing posted),
`FidezOutcomeUnknownException` (any other unexpected status: the notary may or may not have acted),
`FidezUnusableResponseException` (the success status with an unusable body: from `registerMandate`,
`submitAction` or `getActa` a body that is not a JSON document at all - cut short, empty, or an HTML
page - and from `notaryPublicKeyPem` one that is not a PEM; after a 201 the write DID land), and
`FidezTransportFailureException` when there was **no complete HTTP answer at all**.
That last one carries the `IOException` behind it as its cause and a machine-readable `reason()`:
`TIMEOUT` (no complete answer before the connect or the request deadline; the client's own defaults are
10 s and 30 s, and the request deadline covers the WHOLE exchange, body included, so a body that stalls
after the headers ends as a `TIMEOUT` - whose cause is then an `HttpTimeoutException` this client
creates - instead of hanging), `UNREACHABLE` (no connection was established: refused, unknown host, no
route) or `IO` (the connection broke mid-answer, or any other transport error). Its `httpStatus()` is
`-1`, its `code()` is `TRANSPORT_<reason>` and its body is `null`. After `TIMEOUT` or `IO` on a write the outcome is UNKNOWN:
resolve it by the `clientActionRef` that was sent, and re-submit only with that same ref. Until
2026-09-25 a transport failure escaped as a bare `UncheckedIOException`, so a caller that caught only
`FidezCallFailure` missed it.

**Not in that family**, stated so nobody assumes otherwise: `FidezSchemas.FidezSchemaViolation` (a
request that does not conform, thrown before anything is sent, or a success answer that parses but has
the wrong shape - after a 201 the write landed); `FidezMissingCredentialException` (no API key: the call
never reaches the wire); `IllegalStateException` when the calling thread is interrupted while waiting
(the exchange is cancelled; on a write the outcome is UNKNOWN); and `IllegalArgumentException` for an
argument that cannot form a request, such as an `actaId` that is not valid in a URI path (nothing is
sent). `isUp()` throws none of these: it answers `false`. `FidezReplayCli` reports a transport failure on
an action line as a line failure (OUTCOME UNKNOWN after `TIMEOUT` or `IO`; not sent after `UNREACHABLE`)
and goes on with the next line, as it already did for a refusal or an unknown status; any other exception
still ends the run (a failure on a mandate line or on the public-key fetch, and on an action line a schema
violation or an unreadable 201 body).

## Known limits, stated rather than implied

- The schemas encode the shape the system EMITS, which is not the same as the shape it INTENDS. Where
  the two could differ the artifact won, and each schema says so in its own `$comment`.
- `approvalSignatureBase64` is pinned as a non-blank string and NOT as base64, because this build only
  checks that an approval signature is PRESENT and never verifies it — there is no approver key
  registry yet. A base64 pattern here would assert a guarantee the code does not make.
- `fidez-ingest-refusal` has been observed on a narrow set of refusal codes only.
- The `$id` namespace `https://fidez.dev/` is a placeholder until the trademark question is settled.
  When the set is published, the published copy gets a frozen, version-named URL; `current` is the
  working copy inside this repo.
