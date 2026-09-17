# Agent Notary — Phase 0 "beta 1"

Agent Notary is a **SaaS for AI agents**, not an "AI SaaS". It is a deterministic, no-model witness
and verifier for money-moving actions an AI agent takes on behalf of a human or a company. Every
verdict it produces comes from six fixed, auditable rules — never from a model. The AI in this project
built the code; no AI is in the proof itself. That separation from any model vendor is the whole point:
an agent built on any model, from any vendor, can be notarized the same way.

Read `ACTA-SPEC-v0.md` (not shipped in this repo — see the harness project's
`meta/ventures/agent-notary/ACTA-SPEC-v0.md`) for the full specification this beta implements. In
short: a **mandate** sets the limits an agent may act under; every **action** the agent takes is
witnessed after the fact; a deterministic **verifier** checks six invariants against the mandate and
the ledger; the result is signed and chained into an **acta** — a portable, offline-verifiable receipt.

## What this beta actually does

1. **Mandate registration** (`mandate` package) — register a mandate (principal, agent, validity
   window, per-transaction and per-day limits, allowed currencies, counterparty allow/deny lists, an
   optional approval threshold). Mandates are immutable; amending one creates a new linked version.
2. **Action ingest** (`ingest` package) — submit an action event after the fact (witness mode only:
   this never blocks a payment, it only records and judges it).
3. **Double-entry ledger** (`ledger` package) — every witnessed action posts a debit and a credit in
   integer minor units, with the pre- and post-balance of both accounts recorded.
4. **Deterministic verifier** (`verifier` package) — the six invariants from the spec, as pure
   functions with no model involved: money conservation, no overdraft, mandate respected (including
   per-day cadence), approval present when required, rail match, chain continuity.
5. **Hash chain + ML-DSA signing** (`chain` and `sign` packages) — each acta is chained by SHA-256 to
   the previous one and signed with **ML-DSA-65 (FIPS 204, post-quantum)** via BouncyCastle
   (`bcprov-jdk18on` 1.84), reusing the exact JCA calls proven out in the CEO's LedgerMind project
   (`C:\me\MCPs finance 1\ledgermind`, same author — see `BcMlDsaSigner`'s javadoc for the precise
   reuse). **This is real ML-DSA, not a placeholder** — see "ML-DSA is real" below.
6. **Acta output** (`acta` package) — a JSON record with its verdicts, hash and detached signature,
   fetchable over REST, and re-verifiable completely offline.
7. **Offline verifier CLI** (`acta-verify-cli` module) — `java -jar acta-verify.jar <acta.json>
   <notary-public-key.pem> [<previous-acta.json>]` re-derives the hash, the chain link, the signature
   and all six invariants from the acta's own embedded data — no network call, no dependency on the
   running service. The optional third argument enables a REAL chain-linkage check (see "Fixes from the
   2026-09-15 adversarial review" below, defect CC-6).

## Fixes from the 2026-09-15 adversarial review

An independent adversarial pass found five false-PASS defects before beta-1 shipped. Each was fixed
with a red-then-green regression test (the red command and its pre-fix output are recorded in the
handoff, and as a comment on the now-green test):

- **AV-1 — approval reuse.** A human approval now carries WHICH action it was issued for (mandate
  id/version, counterparty, amount, currency — see `HumanApproval`). An approval genuinely obtained for
  one action can no longer authorize a different one; a mismatch fails `APPROVAL_VALID` /
  `APPROVAL_MISMATCH`, naming which field(s) differ.
- **OD-1 / OD-2 — overdraft leg-flip.** `NO_OVERDRAFT` now checks BOTH ledger legs (not just the debit
  side), and `MANDATE_RESPECTED` rejects a non-positive `amountMinor` as `INVALID_AMOUNT` before it ever
  reaches the ledger — closing the negative-amount trick that flips which leg actually loses money.
- **MR-3 — open-ended superseded mandate.** `MandateRegistry.amend()` CLOSES the version it supersedes
  (tightens its `validUntil` to just before the amendment instant, never loosening it).
  **This fix was INCOMPLETE as shipped on 2026-09-15, and the independent verification of 2026-09-17
  measured it still exploitable**: closing the old version only helped if the instant being compared was
  trustworthy, and it was not — `occurredAt` is supplied by the client and was bounded only by the
  `TIMESTAMP_SKEW` guard, so **an action citing a superseded version and stamped anywhere inside that
  backdating window (default 24 h) still passed**, carrying the old version's looser limits. Two smaller
  edges failed too: an action stamped exactly at the amendment instant (the comparison was strict), and a
  same-clock-tick race (`Instant.now()` has about 1 ms effective granularity on the build machine, so an
  amend and an ingest inside one tick carry the identical instant). All three are closed in the
  2026-09-17 pass below.
- **CC-6 — tautological chain check.** A single acta's embedded `CHAIN_CONTINUITY` verdict, checked
  alone, cannot tell a genuine link from a forged-but-self-consistently-resealed one (comparing a value
  to itself). `ActaOfflineVerifier` and the CLI now accept the ACTUAL previous acta as an optional
  independent source; without it, the limitation is stated explicitly in the output rather than silently
  claimed as verified (see "Limits" below). The very first acta of a chain (`chainSeq == 1`) is fully
  checked either way, against the fixed genesis constant.
- **MR-1 / MR-2 — client-controlled timestamp.** The per-day cadence bucket is now keyed by the
  notary's OWN receive time (`receivedAt`, an in-process clock reading), never by the client-supplied
  `occurredAt` — otherwise a client could evade the per-day limit by declaring different "days" for
  actions that really happened seconds apart. Separately, `MANDATE_RESPECTED` now rejects an
  `occurredAt` too far from `receivedAt` as `TIMESTAMP_SKEW` (configurable, default 24h via
  `agent-notary.max-timestamp-skew` — see `application.yml`). The day boundary is UTC (an `Instant` has
  no timezone; truncating to `ChronoUnit.DAYS` floors to UTC midnight by construction).

## Fixes from the 2026-09-17 independent verification

A fresh-context adversarial verification ran 32 cases against the real ingest path and the real packaged
CLI. It caught 11 and **missed 21**, including three tampered, signed acta files the shipped
`acta-verify.jar` reported as `OVERALL: PASS` with exit code 0. This build closes the following. Each has
a permanent regression test that was RED at commit `bc953dd` and is GREEN now.

- **Three displayed fields were OUTSIDE the signature.** `evidenceGrade`, `chainSeq` and
  `signatureAlgorithm` were not hashed, so editing them on a signed file on disk changed nothing the
  verifier looked at. They are now inside the signed canonical facts (`ActaCanonical.SignedAttributes`).
- **The acta format is now VERSIONED (`agent-notary-acta/v2`).** Because the signed byte string changed,
  an acta produced by the earlier build cannot be re-hashed by this one — and is **refused by name**
  (`ACTA_FORMAT_UNSUPPORTED`) rather than silently re-hashed under today's rules. A pre-2026-09-17 acta
  carries no `actaFormatVersion` field, which is exactly how it is recognised. The signature domain
  string moved to `agent-notary:acta:v2:` in lockstep. **Old actas must be re-notarized; there is no
  migration path and deliberately so.**
- **MR-3 (superseded mandate), properly closed.** The mandate validity window is now evaluated at the
  notary's own `receivedAt`, never the client-supplied `occurredAt`, so backdating inside the skew window
  no longer resurrects a superseded version. The prior version is closed one nanosecond before the
  amendment instant and the comparison is exclusive, which also closes the exact-instant and
  same-clock-tick races.
- **MONEY_CONSERVATION was decorative and now has teeth.** Both sides were derived from the same posting,
  so they were equal by construction and the check could never fail (measured `[true × 7]` over seven
  hostile amounts). It is now bound to the action: the amount that moved must equal the amount the acta
  DECLARES, so an acta declaring 100 while moving 100,000,000 fails `LEDGER_EFFECT_NOT_BOUND_TO_ACTION`.
- **The stored CHAIN_CONTINUITY verdict was tautological** — a value compared to itself, `[true,true,true]`
  over three consecutive actas — so the portable receipt carried a check that had never been performed. It
  is now an explicit `UNVERIFIED_AT_CREATION` marker naming where the real check lives.
- **Approvals are single-use.** One approval object authorised five separate 1,000,000 payments. An
  approval now needs a non-blank `approvalId` and a non-blank `approverId`, and a second use fails
  `APPROVAL_REPLAYED`.
- **One rail transaction settles one action.** A byte-identical action submitted twice debited the
  principal twice, and two unrelated actas could cite the same `railTransactionId`. A second use now fails
  `RAIL_TRANSACTION_REPLAYED`; a blank rail id fails `RAIL_TRANSACTION_ID_MISSING`.
- **Identifier normalisation.** `Scammer-X` and `" scammer-x"` walked past a `scammer-x` deny list, and one
  principal spelled two ways got two independent shadow balances. Counterparty comparisons and the
  principal's ledger account key now go through one shared normaliser (trim + casefold).
- **The per-day cadence bucket is keyed by (principal, mandate, currency).** It used to be keyed by
  principal alone, which summed USD and JPY minor units into one number and let a client raise its own cap
  by citing a looser mandate. The per-day accumulator also wrapped negative on overflow (a declared day
  total of −9,223,372,036,854,675,819 passed every cap); it now saturates.
- **`ChainAuditor.audit` no longer trusts the record's own `coreHash`.** It recomputes the facts, and it
  verifies the signature when a key is supplied (`GET /api/actas/audit-chain` supplies the notary's own).
  A stored record whose facts were rewritten while its declared `coreHash` was left alone used to audit as
  `intact=true`.
- **The CLI never prints a bare `OVERALL: PASS` for an unpinned key.** A self-consistent chain signed by an
  attacker's own key and verified with that key printed a clean PASS. The CLI now always prints a
  `TRUST_ANCHOR` line with the SHA-256 fingerprint of the key it was handed; with no pin configured the
  OVERALL line is qualified, and with `AGENT_NOTARY_TRUSTED_KEY_SHA256` set to a DIFFERENT fingerprint the
  run FAILs with exit code 1.

## Modules

- `notary-core` — plain Java, no Spring: the domain model, the ledger, the six invariants, the hash
  chain, the ML-DSA signer, the acta JSON codec, and the offline re-verification logic
  (`ActaOfflineVerifier`) that both the app and the CLI run.
- `notary-app` — the Spring Boot 3.5 / Java 21 service: REST endpoints, the in-memory mandate registry
  and ledger wired as Spring beans, and the notary key manager.
- `acta-verify-cli` — the standalone offline verifier, packaged as `acta-verify.jar` via
  `maven-shade-plugin`.

## How to run

```
mvn -q package
demo/run-demo.sh
```

The demo registers one mandate (per-transaction max 100.00 USD, per-day max 250.00 USD, currency USD,
one denied counterparty), submits three actions where the third exceeds the per-transaction limit,
prints the three actas, and runs the offline CLI on all three: **PASS, PASS, FAIL** (naming the rule
`MANDATE_RESPECTED` / `PER_TRANSACTION_MAX_EXCEEDED`). It starts the packaged app jar on port 8089
(override with `DEMO_PORT`), points `AGENT_NOTARY_KEY_DIR` at a fresh temp directory, and shuts the
server down when it exits. It requires `curl` and `jq` on PATH, and a Java 21 runtime resolvable via
`$JAVA_HOME` (falls back to `java` on PATH; either way it checks the major version and fails loudly on
a mismatch — see the PLATFORM NOTE in `demo/run-demo.sh`, this matters because a bare `java` on some
machines, including the one this beta was built on, resolves to an older JDK than the one Maven uses).

To run the service by hand instead of through the demo script:

```
export AGENT_NOTARY_KEY_DIR=/some/path/outside/this/repo
java -jar notary-app/target/notary-app-0.1.0-beta1.jar
```

The service refuses to start if `AGENT_NOTARY_KEY_DIR` is not set (fail-closed — there is no insecure
default key). On first start it generates a new ML-DSA-65 key pair into that directory
(`notary-private.key`, `notary-public.pem`); on later starts it loads the existing one.

REST surface: `POST /api/mandates`, `POST /api/mandates/{id}/amend`, `GET /api/mandates/{id}`,
`GET /api/mandates/{id}/versions[/{n}]`, `POST /api/actions`, `GET /api/actas/{id}`, `GET /api/actas`,
`GET /api/actas/audit-chain`, `GET /api/notary/public-key`.

## Evidence-grade labels

Every acta carries an `evidenceGrade`, honestly reflecting what backs it — never inflated:

- **DECLARED** — the agent's own account of the action, with no independent confirmation from the
  rail that moved the money. This is what beta-1 produces for every action that omits a
  `railConfirmation`.
- **ATTESTED** — a rail confirmation was supplied, it names a non-blank rail transaction id, that rail
  transaction has not already settled another acta, and it matches the intent — i.e. **invariant 5
  (`RAIL_MATCH`) actually PASSED**. The grade is derived from that verdict, not from the mere presence of
  a `railConfirmation` object.
  *(Correction, 2026-09-17: until this build the README said "supplied and matches the intent" while the
  code stamped ATTESTED on mere presence. The independent verification measured both consequences: a
  confirmation with `railTransactionId = ""` was graded ATTESTED, and a confirmation that outright
  CONTRADICTED the intent was graded ATTESTED while `RAIL_MATCH` printed FAIL on the same acta. The code
  now does what this line says.)*
- **SIGNED** — the rail's own confirmation is itself cryptographically verified (the rail signed its
  confirmation, and the notary checked that signature). **Beta-1 never emits this grade** — there is no
  rail-signature verification yet. Phase 1 (`DEV-PLAN-v0.md`) adds it per-rail as each integration's
  signed-confirmation capability is confirmed.

## ML-DSA is real, not a placeholder

`BcMlDsaSigner` calls `KeyPairGenerator.getInstance("ML-DSA", "BC")` with
`MLDSAParameterSpec.ml_dsa_65` and `Signature.getInstance("ML-DSA", "BC")`, via
`org.bouncycastle:bcprov-jdk18on:1.84` on Java 21 — the exact library, version and JCA calls already
proven out in LedgerMind's `MlDsaJournalSigner`. `BcMlDsaSignerTest` exercises real key generation,
signing, a true-verify and two distinct false-verify cases (tampered message, wrong key) against the
actual BouncyCastle provider — not mocked. The demo above signs and verifies for real, end to end,
including through the packaged `acta-verify.jar`.

## Limits (honest, beta-1)

- **Witness mode only.** The notary never blocks a payment. It records what happened and judges it
  after the fact. Gate mode (asking the notary before the rail acts) is Phase 3 work.
- **No custody of funds, no crypto token, no anonymous replication** — by design (`ACTA-SPEC-v0.md`
  section 7, non-goals).
- **In-memory store, not H2/Postgres.** The task brief allowed an H2 store "if it keeps the code path
  identical"; beta-1 instead uses plain in-memory Java collections (`MandateRegistry`, `LedgerBook`,
  `ActaStore`) behind the same interfaces a database-backed implementation would need, so swapping in
  Postgres later (Phase 1) does not change any caller. Restarting the process loses every mandate,
  posting and acta. There is no persistence yet.
- **Single notary key, no HSM/KMS.** The private key is a plain file on disk (base64 PKCS8), readable
  by whatever OS user runs the process. No OS-level file permission hardening is applied. Phase 2 work.
- **No witnesses or replicas.** Nobody but this one notary process holds a copy of the chain; there is
  no daily-head countersignature by an external party yet (`ACTA-SPEC-v0.md` section 1, "Witnesses").
- **No external trust anchor for the notary's own key.** Signature verification (both server-side
  audit and the offline CLI) proves message integrity against a supplied public key, not who the
  signer is. Pinning/anchoring the notary's public key outside this system is a deployment decision,
  not something this beta does for you.
- **Mandates are UNAUTHENTICATED: no principal signature, no notary countersignature.** `ACTA-SPEC-v0.md`
  section 2 says a mandate is "signed by the principal (and countersigned by the notary on registration)".
  **Neither exists in this build.** The `Mandate` record has no signature field at all (its full field
  list is: mandateId, version, previousVersion, principalId, agentId, validFrom, validUntil,
  perTransactionMaxMinor, perDayMaxMinor, allowedCurrencies, counterpartyAllowList, counterpartyDenyList,
  approvalRequiredThresholdMinor, openingBalanceMinor, createdAt). Anyone who can reach
  `POST /api/mandates` can register any mandate in any principal's name, and nothing later in the chain
  can tell an authorised mandate from a fabricated one — every acta's guarantee is therefore conditional
  on the mandate having been registered by someone you trust. There is no auth on the endpoint either
  (see "No auth, no UI" below). Closing this needs a principal key and a registration countersignature;
  it is Phase 1/2 work and is NOT in beta-1.
- **Approval checking is presence + identity + binding + single-use + window, not a cryptographic
  signature.** `APPROVAL_VALID` checks that a human approval exists, carries a non-blank `approvalId` and
  a non-blank `approverId`, is bound to THIS action (mandate id/version, counterparty, amount, currency —
  AV-1 fix), has not already been used for an earlier action (AV-2 fix, single-use), was given before the
  action, and is inside its stated validity window. It does NOT verify a cryptographic signature from the
  approver — there isn't one yet — and **a mandate carries no approver allow-list**, so ANY non-blank
  approver id is accepted. The single-use id therefore stops verbatim REPLAY, not FORGERY: whoever can
  mint an approval can mint a fresh id with it.
- **Chain continuity, offline WITHOUT the previous acta, is self-consistency only.** A single acta file,
  verified offline with no access to its actual predecessor, can only prove its own hash recomputes
  correctly (tamper-evidence on its own content) — it CANNOT prove a genuine link to a real prior
  record (CC-6). Pass the previous acta as the CLI's optional third argument (or to
  `ActaOfflineVerifier.verify(record, key, previousActa)`) for a real check; without it, the printed
  `HASH_INTEGRITY` detail says so explicitly rather than silently claiming full chain verification. The
  very first acta (`chainSeq == 1`) is always fully checked, against the fixed genesis constant. Full
  chain integrity across the WHOLE stored log is available server-side regardless via `ChainAuditor`
  (`GET /api/actas/audit-chain`), which walks every stored acta from genesis and does detect a rewritten
  `previousHash` pointer.
- **Timestamp skew is a coarse, configurable guard, not clock synchronization.** `TIMESTAMP_SKEW`
  (default 24h) only rejects GROSS backdating/clock manipulation; it does not attempt NTP-grade
  timestamp verification, and witness mode's "after the fact" reporting needs a generous window.
- **Approval, action-type and rail modelling are simplified.** Action types beyond `pay`/`refund` are
  recorded but not given distinct ledger semantics; there is no per-purpose limit even though the spec
  mentions "purposes allowed".
- **Cadence is metered PER MANDATE, so there is no principal-level aggregate cap.** Since 2026-09-17 the
  per-day bucket is keyed by (principal, mandate, currency), which is what stops a client raising its own
  cap by citing a looser mandate. The direct consequence: **two mandates registered for the same
  principal are metered independently**, so a principal holding a 100,000/day mandate and a 900,000/day
  mandate can move 1,000,000 in a day without any single cap being exceeded. A cross-mandate aggregate
  cap is not implemented and is not in beta-1 (this is case MR-7 of the 2026-09-17 verification, and it
  is still open).
- **`railTimestamp` is recorded but never checked against `occurredAt`.** A rail confirmation whose
  timestamp sits 60 days away from the action it claims to settle still passes `RAIL_MATCH` — the
  plausibility check does not exist (case RM-6, still open).
- **Currency codes are compared exactly, so `usd` is not `USD`.** A legitimate integration sending a
  lowercase currency code against a mandate allowing `USD` fails `CURRENCY_NOT_ALLOWED`. Safe direction,
  but it is a false FAIL and will break real gateway payloads (case PASS-4, still open). Unlike
  counterparty and principal identifiers, currency is NOT normalised.
- **Idempotency needs a rail transaction id.** Duplicate-submission protection keys on
  `railConfirmation.railTransactionId`. An action submitted with NO rail confirmation carries no rail
  identity and is therefore NOT deduplicated — submitting it twice still produces two actas.
- **An empty chain audits as intact.** `ChainAuditor.audit` returns `intact=true, checkedCount=0` for a
  zero-record log, so "the chain is intact" is vacuously true for a wiped store (still open).
- **Conservation is checked per RECORD, never per PERIOD.** `LedgerBook` exposes `allPostings()` but
  nothing ever sums the book, so spec clause 4.1's "per period" conservation is not implemented.
- **Timestamp monotonicity across the chain is never checked.**
- **No auth, no UI** — by design, this is a beta-1 backend only. Combined with the unauthenticated
  mandates above, this means beta-1 assumes a trusted network perimeter.

## Tests

`notary-core`: 69 tests (the six invariants exhaustively, including every adversarial case named in the
original brief — amount exactly at the limit, limit exceeded by one unit, expired mandate, counterparty
on the deny list, missing approval, rail amount mismatch, tampered previous hash — PLUS every defect
from the 2026-09-15 adversarial review with a red-then-green regression test: approval binding
(AV-1), the overdraft leg-flip (OD-1/OD-2), mandate closing on amendment (MR-3), the tautological chain
check (CC-6), and timestamp skew (MR-2) — plus the ledger, mandate versioning, ML-DSA signing, JSON
round-trip, chain auditing and PEM codec).
`notary-app`: 10 tests (fail-closed key manager, full REST flow matching the demo scenario, mandate
amendment, the per-day cadence bucket keyed by receive time (MR-1), non-positive-amount rejection at
ingest (OD-2 wiring)). `acta-verify-cli`: 6 tests (the real CLI entry point, both outcomes, on real
files on disk, including the pair-aware chain check).
