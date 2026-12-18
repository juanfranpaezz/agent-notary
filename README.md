# Agent Notary (Fidez): tamper-evident, post-quantum signed receipts for AI agent actions and refusals

**Agent Notary (Fidez)** is a deterministic witness and verifier for the money-moving actions an AI agent
takes on behalf of a human or a company, including the actions the agent **refuses**. Every action or
refusal is checked against the limits its owner set and sealed into an **acta**: a portable receipt,
chained by SHA-256 and signed with **ML-DSA-65** (FIPS 204, post-quantum), that anyone can re-verify
offline, without trusting the service or any model vendor.

| | |
|---|---|
| Stack | Java 21, Spring Boot 3.5, Maven, BouncyCastle (`bcprov-jdk18on` 1.84) for ML-DSA-65 |
| Modules | 4: `notary-core`, `notary-app`, `acta-verify-cli`, `fidez-sdk` |
| Tests | 852 (478 + 80 + 267 + 27 across the four modules), zero skipped, zero disabled |
| Acta formats | `agent-notary-acta/v4` and `agent-notary-acta/v5` (v5 adds signed refusal receipts) |
| License | Apache-2.0 |

## Quick start

Requires a Java 21 JDK and Maven.

```
mvn -q package     # builds the service jar, the offline verifier jar and the SDK
mvn test           # runs the whole suite
```

Then run the end-to-end demo (details and the PowerShell variant are in [How to run](#how-to-run)):

```
demo/run-demo.sh                                          # macOS/Linux, or Git Bash with curl and jq
powershell -ExecutionPolicy Bypass -File demo\run-demo.ps1  # Windows, PowerShell only
```

The demo registers one mandate, submits three actions (the third exceeds the per-transaction limit),
prints the three actas and verifies them offline with `acta-verify.jar`: **PASS, PASS, FAIL**, naming
the rule that failed.

## Architecture at a glance

1. A **mandate** sets the limits an agent may act under (per-transaction and per-day caps, currencies,
   counterparty lists, optional approval and velocity rules).
2. Each **action** or **refusal** event is witnessed after the fact. This is witness mode: the notary
   records and judges, it never blocks a payment.
3. Every witnessed action posts to a **double-entry ledger** in integer minor units.
4. A deterministic **verifier** checks six fixed invariants against the mandate and the ledger.
5. The result becomes an **acta**, chained to the previous one and signed with ML-DSA-65, fetchable
   over REST and re-verifiable offline with the `acta-verify-cli` module. The `fidez-sdk` module holds
   the JSON Schemas of every wire document, a validator and a thin replay client.

Agent Notary is a **SaaS for AI agents**, not an "AI SaaS". Every verdict it produces comes from six
fixed, auditable rules, never from a model. The AI in this project built the code; no AI is in the
proof itself. That separation from any model vendor is the whole point: an agent built on any model,
from any vendor, can be notarized the same way.

Read `ACTA-SPEC-v0.md` (not shipped in this repo; see the harness project's
`meta/ventures/agent-notary/ACTA-SPEC-v0.md`) for the full specification this beta implements.

## What this beta actually does

1. **Mandate registration** (`mandate` package) — register a mandate (principal, agent, validity
   window, per-transaction and per-day limits, allowed currencies, counterparty allow/deny lists, an
   optional approval threshold, the optional new-counterparty rule N7, the optional rolling
   velocity window N5, the optional calendar-month cap N1 and the optional per-counterparty cap N6, all described below). Mandates are immutable; amending one creates a new linked version.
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

On macOS/Linux, or Windows with Git Bash plus `curl` and `jq`:

```
mvn -q package
demo/run-demo.sh
```

On Windows with nothing but PowerShell and a Java 21 JDK (no bash, no curl, no jq):

```
mvn -q package
powershell -ExecutionPolicy Bypass -File demo\run-demo.ps1
```

Both scripts do the same thing and print the same summary. `run-demo.ps1` is a PARALLEL implementation,
not a wrapper: it uses `Invoke-RestMethod` and `ConvertTo-Json` instead of `curl` and `jq`, because on a
stock Windows machine none of bash, curl-the-real-one or jq is a given, and a partner's first five
minutes should not be spent on their PATH.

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
export FIDEZ_API_KEYS_FILE=/some/path/outside/this/repo/api-keys   # one 'principalId=key' line per principal
read -rs AGENT_NOTARY_KEY_PASSPHRASE && export AGENT_NOTARY_KEY_PASSPHRASE   # typed, not echoed, not in history
java -jar notary-app/target/notary-app-0.1.0-beta1.jar
```

The service refuses to start if `AGENT_NOTARY_KEY_DIR` is not set (fail-closed — there is no insecure
default key). On first start it generates a new ML-DSA-65 key pair into that directory
(`notary-private.key`, `notary-public.pem`); on later starts it loads the existing one.

### The key file passphrase (since 2026-09-26)

Founder decision of 25-09-2026: the private key file gets a password, its backup lives outside his
home directory, and the service accepts that it no longer starts unattended. What the code does:

- **Format.** `notary-private.key` is a standard PKCS#8 `EncryptedPrivateKeyInfo`, PEM
  `-----BEGIN ENCRYPTED PRIVATE KEY-----`: PBES2 with PBKDF2-HMAC-SHA256 (600,000 iterations, random
  16-byte salt) and AES-256-CBC (random IV). The JDK does the cryptography; bcprov only builds the
  ASN.1. OpenSSL reads the same file, so the encrypted backup is recoverable without this program:
  `openssl pkey -in notary-private.key -passin env:AGENT_NOTARY_KEY_PASSPHRASE -pubout -outform DER | sha256sum`
  prints the same fingerprint as the ceremony's pipeline on `notary-public.pem` (checked 2026-09-26
  with OpenSSL 3.5.5). `notary-public.pem` is not encrypted and never changes.
  **Windows and a non-ASCII passphrase:** on Windows, OpenSSL's `-passin env:` reads the variable in
  the ANSI code page, not UTF-8, so a passphrase with any non-ASCII character (ñ, á, ü...) fails there
  with "bad decrypt" although the notary itself accepts it (the JDK derives the key from UTF-8
  bytes). Measured 2026-09-26, OpenSSL 3.5.5 from Git Bash: `env:` failed; `-passin stdin` fed by
  `printf '%s\n' "$AGENT_NOTARY_KEY_PASSPHRASE"` and `-passin file:` holding the UTF-8 bytes both
  printed the right fingerprint (a file holds the passphrase at rest: avoid it, or destroy it after).
  Simplest: keep new passphrases to printable ASCII - length, not accents, is what resists guessing.
- **Changing the passphrase without lowering the cost.** With the notary stopped, the old passphrase
  in `AGENT_NOTARY_KEY_PASSPHRASE` and the new one in `NEW_PASSPHRASE` (both set with `read -rs`):
  `openssl pkcs8 -topk8 -in notary-private.key -passin env:AGENT_NOTARY_KEY_PASSPHRASE -v2 aes-256-cbc -v2prf hmacWithSHA256 -iter 600000 -passout env:NEW_PASSPHRASE -out notary-private.key.new`,
  then start the notary on a COPY of the directory holding `notary-private.key.new` renamed to
  `notary-private.key` with the new passphrase; only when it starts, replace the file and the external
  backup. `-iter 600000` is required: OpenSSL's default is 2048, and the notary REFUSES to start on a
  file below 600,000 iterations ("Unsupported encrypted key file (iteration count 2048 is below
  600000)"), even with the right passphrase. Checked 2026-09-26 with OpenSSL 3.5.5: the re-encrypted
  file loads under the new passphrase with the same fingerprint, the old one is refused, and the same
  command without `-iter` is refused. The same Windows non-ASCII caveat applies to `env:` here.
- **Where the passphrase comes from.** Only the environment variable `AGENT_NOTARY_KEY_PASSPHRASE`,
  or, when it is unset, an echo-off prompt if the service runs on a real terminal (the JDK needs
  stdin and stdout to be a console; a Git Bash/mintty window is commonly NOT one - not tested here -
  so there use the variable).
  A `-DAGENT_NOTARY_KEY_PASSPHRASE=...` or any command-line argument containing "passphrase" is a
  refusal to start, checked first in `main`, whatever the key file (also on the plaintext opt-in
  path, where no passphrase is needed). The value is never logged or printed.
- **Refusals (exit code 1, nothing started):** an encrypted file with no passphrase; a wrong
  passphrase (or a damaged file, or a private key that does not match `notary-public.pem`); an
  encrypted file whose PBKDF2 iteration count is below 600,000, even with the right passphrase; an
  UNENCRYPTED file without the opt-in below (the message names the migration command); an empty
  directory (a new key) with neither a passphrase nor the opt-in; a new key with a passphrase shorter
  than 12 characters. With a passphrase, a NEW key is written encrypted from its first byte.
- **One-time migration of an existing plaintext key:** `java -jar notary-app-0.1.0-beta1.jar encrypt-key-file`
  with `AGENT_NOTARY_KEY_DIR` set and the passphrase in the variable (or typed twice at the prompt).
  It encrypts in place (temp file in the same directory, one atomic rename), re-reads and verifies
  the result, prints the unchanged fingerprint, and writes NO plaintext backup; any extra argument
  is refused. Then copy the ENCRYPTED `notary-private.key` and `notary-public.pem` to a backup
  outside your home directory.
- **Plaintext opt-in:** `AGENT_NOTARY_ALLOW_PLAINTEXT_KEY=true` (environment or `-D`, exactly
  "true": lower case, no surrounding spaces; "TRUE", " true" or "yes" are NOT the opt-in) lets an
  unencrypted file load, or be minted, with a WARN on every start. Only the test JVM
  (`notary-app/pom.xml`) and the throwaway demo scripts set it. It never applies to an encrypted file.

Limits, stated plainly:

- The service no longer starts unattended: every start, including after a crash or a reboot, waits
  for a human with the passphrase.
- While the notary runs, the passphrase sits in its process environment, readable by the same OS
  user and by administrators; `unset` it in the shell after start, but it cannot be removed from the
  running process. The decrypted key is in JVM memory while the service runs (no HSM). Copies of the
  passphrase are zeroed after use where the JDK allows it (the environment string cannot be).
- It protects the file at rest (a stolen disk, a copied file, a backup). It does not protect against
  malware running as the same user while the notary runs or while the passphrase is typed.
- PBKDF2 is not memory-hard: a short or guessable passphrase can be brute-forced offline from a
  stolen file. The 12-character minimum is a length check, not a strength check.
- AES-CBC carries no integrity tag: a tampered file is reported as "wrong passphrase or damaged
  file" (or as a key that does not match `notary-public.pem`), not as tampering.
- The migration cannot erase the old plaintext bytes from the disk's free space, nor any earlier
  plaintext copy (backups, sync folders): destroy those by hand.
- A forgotten passphrase is a lost key. The backup is encrypted with the same passphrase; there is no
  recovery path other than the revocation runbook and a new identity.
- The terminal-prompt path is not covered by automated tests (the test JVMs have no terminal); the
  environment-variable path is (unit tests, a child JVM of the real `main`, and the packaged jar).
- An argument is recognised as a passphrase only if it contains the word "passphrase"; a bare
  value cannot be recognised.

### API keys (the client-key model, since 2026-09-24)

- **One key per principal.** The notary loads its keys at startup ONLY from the environment variable
  `FIDEZ_API_KEYS` (`principalId=key,principalId=key`) or from a keys file named by `FIDEZ_API_KEYS_FILE`
  (or the property `agent-notary.auth.keys-file`), one `principalId=key` line per principal, `#` for comments.
  A key passed as a command-line or `-D` property is REFUSED at startup. With no key configured the service
  refuses to start; there is no profile or flag that opens it. Keys are held only as SHA-256 digests and
  compared in constant time.
- **The client sends its key on every request** as `Authorization: Bearer <key>`. The SDK (`FidezClient`)
  takes it from its constructor or from the environment variable `FIDEZ_API_KEY`, never from argv; with no
  key it fails before sending anything.
- **What the key allows.** Writes act only for the key's own principal: a write whose body names another
  principal is refused `403`, whatever the id; a write on another principal's mandate (an action or an
  amendment) answers exactly like a mandate id that does not exist, the same `404 MANDATE_NOT_FOUND`, and
  nothing is witnessed or amended (see the equal-404 rule under Limits). Reads return only the key's own principal's
  actas and mandates; another principal's acta or mandate answers exactly like an id that does not exist
  (`404`), and `GET /api/actas` lists only the caller's actas. No key or a wrong key: `401`, same body.
- **Open without a key: only `GET /api/notary/public-key`**, which is what verifying an acta you already hold
  needs (verification itself is the offline CLI). There is no health endpoint in this build.
- The demo scripts generate a fresh random key per run and print "clave de demo generada, no reutilizar";
  there is no fixed key anywhere in this repository.

REST surface (all behind the caller's API key except the last): `POST /api/mandates`,
`POST /api/mandates/{id}/amend`, `GET /api/mandates/{id}`, `GET /api/mandates/{id}/versions[/{n}]`,
`POST /api/actions`, `GET /api/actas/{id}`, `GET /api/actas`, `GET /api/actas/audit-chain` (whole-chain
verdict, per-link list cut to the caller's actas); open: `GET /api/notary/public-key`.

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
**READ THIS BEFORE USING THE WORD "ATTESTED" WITH ANYONE (2026-09-17).** Today the rail confirmation is
**CLIENT-SUPPLIED, in the same request body as the intent it is supposed to corroborate.** The notary does
not fetch it from the rail, does not call the rail, and has no rail adapter at all. So `ATTESTED` means
exactly one thing: *the client made two statements and they agree with each other*. It does NOT mean the
rail told us anything. A client that is wrong, or lying, about both halves produces an `ATTESTED` acta.
Every acta now carries a signed `evidenceSource` field (`CLIENT_SUPPLIED` / `NOTARY_FETCHED`), the offline
CLI prints it next to the grade in those words, and every acta this build emits is `CLIENT_SUPPLIED` —
there is no code path that can produce the other value yet. What upgrades `ATTESTED` into something
stronger is a rail adapter that fetches the confirmation independently; that is Phase 1.

- **SIGNED** — the rail's own confirmation is itself cryptographically verified (the rail signed its
  confirmation, and the notary checked that signature). **Beta-1 never emits this grade** — there is no
  rail-signature verification yet. Phase 1 (`DEV-PLAN-v0.md`) adds it per-rail as each integration's
  signed-confirmation capability is confirmed.

### The grade is re-derived offline, not taken on our word (2026-09-22)

Until this date `ActaOfflineVerifier` re-derived all six invariants from the acta but **never re-derived
`evidenceGrade`**. The grade was protected against TAMPERING — it is inside the signed canonical facts,
so editing it on a stored file fails as `CORE_HASH_MISMATCH` — but it was not protected against the
notary having sealed the WRONG grade in the first place. The single most load-bearing value on the
receipt was the one value a third party had to take on our word, which is exactly the trust this product
sells the absence of.

It is now re-derived. Every input the grading rule needs is carried in the acta and covered by the
signature: the rail confirmation's four fields, the action event, the notary's `railTransactionFirstUse`
observation and `railTimestampOrNull` are all inside `ActaCanonical.canonicalFacts`. So the answer to
"can a third party re-derive the grade with no help from us" is **yes, for both grades this build can
emit** (`DECLARED`, `ATTESTED`). A disagreement is a FIRST-CLASS failure with its own token,
`EVIDENCE_GRADE_MISMATCH`: its own `EVIDENCE_GRADE` line in the CLI output, `OVERALL: FAIL`, exit code 1.
A silent mismatch would be worse than not checking at all.

The rule is **deliberately written out a second time** inside `ActaOfflineVerifier` instead of being
shared with `ActaBuilder`. A single helper called by both would make the check inert against the failure
it exists for: a regression inside that helper moves the sealed grade and the re-derived grade together,
they agree, and both are wrong.

**What this still does NOT prove, stated next to the PASS.** It proves only that the grade follows the
rail evidence the acta CARRIES, under the rule above. It is not a check that the rail evidence is
genuine: with `evidenceSource = CLIENT_SUPPLIED`, `ATTESTED` means the client's two statements agree,
never that the rail told us (same limit as above). `SIGNED` is not re-derivable at all — nothing in the
acta carries a rail signature — so an acta declaring it fails the check rather than being accepted. Two
notary observations, `railTransactionFirstUse` and `approvalFirstUse`, and the aggregate
`cumulativeDayTotalMinorIncludingThis`, remain unverifiable from a single acta and are still taken on
the notary's word; `ChainAuditor` is what checks them server-side across the whole log.

## ML-DSA is real, not a placeholder

`BcMlDsaSigner` calls `KeyPairGenerator.getInstance("ML-DSA", "BC")` with
`MLDSAParameterSpec.ml_dsa_65` and `Signature.getInstance("ML-DSA", "BC")`, via
`org.bouncycastle:bcprov-jdk18on:1.84` on Java 21 — the exact library, version and JCA calls already
proven out in LedgerMind's `MlDsaJournalSigner`. `BcMlDsaSignerTest` exercises real key generation,
signing, a true-verify and two distinct false-verify cases (tampered message, wrong key) against the
actual BouncyCastle provider — not mocked. The demo above signs and verifies for real, end to end,
including through the packaged `acta-verify.jar`.

## Control N7: a first payment to a new counterparty needs a human approval (since 2026-09-25)

The attack it answers: a USD 1.00 payment to an account that is on the allow-list but that nobody has
ever paid before used to pass clean (mandate respected, approval not required, no human involved).

- **How to turn it on.** Register (or amend) a mandate with `"newCounterpartyRequiresApproval": true`.
  Absent or `false` means off; `false` is stored as absent. An amendment replaces the whole mandate, so a
  new version keeps the rule only if the amendment says `true` again.
- **What "new" means, exactly.** A counterparty is NEW under a mandate unless an earlier acta in this
  notary, citing the same `mandateId` (any version) and the same principal and naming the same
  counterparty (compared after `normalizeId`: NFKC, invisible characters stripped, lower-cased), passed
  BOTH `MANDATE_RESPECTED` and `APPROVAL_VALID`. "Any version" includes a version registered with the
  rule off: a payee paid and passed under it counts as seen once a later version turns the rule on. The
  acta's `allPass()` is deliberately NOT the test. Not because it would never be true: on an honest fresh
  acta whose five performed checks pass it IS true, since the sixth stored verdict,
  `CHAIN_CONTINUITY_UNVERIFIED`, is recorded with `pass=true`. The reason is that `allPass()` also ANDs
  four rules unrelated to whether the principal authorised this payee (`MONEY_CONSERVATION`,
  `NO_OVERDRAFT`, `RAIL_MATCH` and that chain verdict), so an unrelated failure, for example a rail
  mismatch, would keep an authorised payee new.
- **What it records.** When the rule is on and the counterparty is NEW, a human approval is required
  (in addition to the existing amount threshold). No approval -> `APPROVAL_VALID` FAIL with the code
  `APPROVAL_MISSING_NEW_COUNTERPARTY`. An approval that is present runs the same checks as any other
  approval (approver allow-list, signature present, binding, single use, validity window). Once an acta
  to that payee passes both checks, later payments to it are `APPROVAL_NOT_REQUIRED` (unless the amount
  threshold applies). A payee that appeared only in FAILED actas stays new: one failed attempt does not
  "launder" it.
- **It records a FAIL verdict, it never blocks the payment.** Witness mode, like everything else here:
  the FAIL acta is signed, appended to the chain, the shadow ledger posts the amount, and the HTTP answer
  is the same status as any other acta with a FAIL verdict (for example `PER_DAY_MAX_EXCEEDED`). There is
  no new refusal and no seventh rule: the check is a sub-code of `APPROVAL_VALID`.
- **Acta format.** An acta whose mandate declares the rule is sealed as `agent-notary-acta/v5`: the v4
  facts plus a tagged tail with the snapshot's `newCounterpartyRequiresApproval` and the notary's own
  observation `counterpartyNewUnderMandate` (true/false), both under the hash and the signature, signed
  under the domain `agent-notary:acta:v5:`. Every other acta is still `agent-notary-acta/v4`, byte for
  byte as before (guarded by `ControlFreeByteIdentityGoldenTest`). The offline verifier and
  `acta-verify-cli` accept both; a v4 acta carrying any control field, or a v5 acta missing the fields of
  a control its snapshot declares, is refused as `ACTA_FORMAT_UNSUPPORTED`. On a v4 acta the KEY is refused whatever its value: a value the
  parser would drop (`null`, or `false` for the snapshot flag, which is stored as absent) is refused when
  the file is read, any other value by the verifier. `fidez-acta.schema.json` enforces the same pairing
  (v4 forbids every control field; a v5 acta carries exactly the fields of the controls its snapshot
  declares - for N7 both fields, with the snapshot flag `true`; N5 below).

Order of operations at ingest (the one ordering that decides correctness):

```mermaid
sequenceDiagram
    participant C as Client
    participant S as ActaStore.ingest
    participant B as ActaBuilder
    C->>S: action (after the fact)
    S->>S: receivedAt = notary clock (injectable java.time.Clock)
    S->>S: read seen-set -> counterpartyNewUnderMandate
    S->>B: build(..., counterpartyNewUnderMandate)
    B->>B: verdicts (APPROVAL_VALID uses the flag), seal, sign (v5)
    B-->>S: acta
    S->>S: add payee to seen-set ONLY if MANDATE_RESPECTED and APPROVAL_VALID passed
    S-->>C: acta (PASS or FAIL, always signed and posted)
```

```mermaid
stateDiagram-v2
    [*] --> NEW
    NEW --> NEW: acta FAILS mandate or approval check
    NEW --> SEEN: acta passes BOTH mandate and approval checks
    SEEN --> NEW: notary process restarts (in-memory seen-set)
```

### Limits of N7 (what the code does, stated plainly)

- **It only sees the actions the client sends.** An agent that never reports a payment is not checked.
- **A restart resets it.** The seen-set lives in memory in `ActaStore`, like the actas and the ledger.
  After a restart every counterparty reads NEW again, so the next unapproved payment to a payee approved
  before the restart records `APPROVAL_MISSING_NEW_COUNTERPARTY` (over-flags: the safe direction).
- **The offline verifier trusts the recorded observation.** It re-derives the verdict from the
  `counterpartyNewUnderMandate` value signed into the acta; it does not re-count the chain from one
  acta (the same trust class as the per-day total).
- **Refunds are not exempt.** The action type is declared by the client, so a `refund` from a
  never-approved counterparty also records the FAIL.
- **Spelling.** `" Seller-Known "` and `seller-known` are the same payee; a Unicode dash or a Cyrillic
  look-alike letter is a different payee and reads NEW (over-flags).
- **Scope.** Per mandate id (all its versions) and principal; not per currency. A payee approved under
  mandate A is new under mandate B.
- **The approval signature is checked for presence, not verified** (the existing limit of
  `APPROVAL_VALID`, unchanged).
- **The first approved payment to a new payee is recorded with `counterpartyNewUnderMandate=true`** (it
  was new at that moment) and passes if its approval is valid.

## Control N5: a rolling velocity window, no midnight reset (since 2026-09-25)

The attack it answers: the per-day cap is a calendar bucket (notary UTC day) that empties at midnight.
USD 49,000 at 23:50 and USD 49,000 at 00:10 each pass a USD 50,000 daily cap, although 98,000 moved in
twenty minutes. Splitting one large amount into pieces that each pass under a cap is the payments attack.

- **How to turn it on.** Register (or amend) a mandate with `"rollingWindowSeconds"` plus at least one
  cap: `"rollingWindowMaxMinor"` (sum of amounts, minor units) and/or `"rollingWindowMaxCount"` (number
  of actions). All three absent = off. Registration refuses, with `MANDATE_ROLLING_WINDOW_INVALID`
  (HTTP 400, nothing registered): a window without any cap, a cap without a window, any value at or
  below zero, or a window longer than 2,678,400 s (31 days). An amendment replaces the whole mandate.
- **What the window is, exactly.** For the same principal (after `normalizeId`), the same `mandateId`
  (all its versions) and the same currency: every positive-amount action this notary witnessed whose
  notary receive time is in `(now - rollingWindowSeconds, now]`, plus the current one. The lower edge is
  exclusive: an action exactly `rollingWindowSeconds` earlier is out. The window is keyed by the notary
  clock, never by the client's `occurredAt`, so back-dating a claim does not move it. Actions that failed
  a check still count (money that moved, moved) - the per-day total's convention.
- **What it records.** Checked inside `MANDATE_RESPECTED`, after `PER_DAY_MAX_EXCEEDED`: sum over the cap
  -> FAIL `ROLLING_WINDOW_MAX_EXCEEDED`; else count over the cap -> FAIL `ROLLING_WINDOW_COUNT_EXCEEDED`.
  The notary's own `rollingWindowTotalMinorIncludingThis` and `rollingWindowCountIncludingThis` are
  recorded in the acta whatever the verdict. The sum saturates at the largest long instead of wrapping.
- **It records a FAIL verdict, it never blocks the payment.** Witness mode: the FAIL acta is signed,
  appended, the ledger posts the amount, and the HTTP answer has the same status as a
  `PER_DAY_MAX_EXCEEDED` acta. No new refusal of an action and no seventh rule.
- **Acta format.** A mandate that declares the window makes the acta `agent-notary-acta/v5`. The v5 tail
  gains a segment tagged `v5-rolling-window` (the three snapshot fields and the two observations) only
  when the window is declared, so an N7-only v5 acta keeps exactly its bytes, and a control-free acta is
  still `agent-notary-acta/v4`, byte for byte. The offline verifier and `acta-verify-cli` re-derive the
  verdict from the recorded observations; an edited total fails verification.

### Limits of N5 (what the code does, stated plainly)

- **It only sees the actions the client sends.** An agent that never reports a payment is not counted.
- **A restart resets every window to zero.** The entries live in memory in `ActaStore`. After a restart
  the window under-counts (the unsafe direction) until it refills.
- **The offline verifier trusts the recorded total and count.** It does not re-count them from the chain
  (the same trust class as the per-day total).
- **First failing clause wins.** An action that already fails an earlier clause (for example
  `PER_DAY_MAX_EXCEEDED`) carries that code, not the rolling one; its total and count are still recorded.
- **Refunds count.** A positive-amount `refund` counts toward the window like any action (day-bucket
  convention); the action type is declared by the client.
- **Currency.** Caps are raw minor units per currency; an agent splitting across currencies is not summed.
- **Memory.** The notary keeps one small entry per positive-amount action per bucket for up to 32 days
  (31 before N1 existed; the extra day lets a calendar month with a daylight-saving hour fit), for every
  mandate, whether or not it declares the window (so a window turned on by an amendment sees
  the earlier versions' recent actions).
- **Not a gate.** It detects and records; stopping the second payment would need gate mode, a later phase.

## Control N1: a cap per calendar month (since 2026-09-25)

What operators say out loud is "per month". The per-day cap alone does not say it: USD 40,000 on each of
three days of one month passes a USD 50,000 daily cap every time, although USD 120,000 left in a month
whose budget is USD 100,000. N1 is that monthly budget. It is built for the calendar month only.

- **How to turn it on.** Register (or amend) a mandate with `"perMonthMaxMinor"` (minor units) and
  `"capTimeZone"` (a time-zone id that `java.time.ZoneId` accepts, for example
  `America/Argentina/Buenos_Aires` or `UTC`). Both absent = off. Registration refuses (HTTP 400, nothing
  registered) with `MANDATE_CAP_TIMEZONE_INVALID` a month cap without a zone, a zone `ZoneId` cannot
  parse, or a zone without a month cap (since N6, a zone may also serve an N6 `CALENDAR_MONTH` cap on its
  own); and with `MANDATE_PER_MONTH_MAX_INVALID` a month cap at or below
  zero. An amendment replaces the whole mandate.
- **What the month is, exactly.** For the same principal (after `normalizeId`), the same `mandateId` (all
  its versions) and the same currency: every positive-amount action this notary witnessed whose notary
  receive time falls in the same calendar month, read in `capTimeZone`, as the current action, plus the
  current one. So 02:00 UTC on 1 October counts into September for a Buenos Aires mandate (it is 23:00 on
  30 September there). Keyed by the notary clock, never by the client's `occurredAt`. Actions that failed
  a check still count (money that moved, moved). The total is read from the same in-memory entries as N5,
  which are kept for every mandate, so a cap switched on by an amendment mid-month sees the earlier
  versions' actions of that month. The month of every entry is read in the zone of the version in force
  NOW: if an amendment changes the zone mid-month, the earlier actions are re-read in the new zone.
- **What it records.** Checked inside `MANDATE_RESPECTED`, after the rolling-window codes: month total
  over the cap -> FAIL `PER_MONTH_MAX_EXCEEDED`. The notary's own `monthTotalMinorIncludingThis` and
  `monthPeriodKey` (for example `2026-09@America/Argentina/Buenos_Aires`: the month, `@`, the declared
  zone) are recorded in the acta whatever the verdict. The sum saturates at the largest long instead of
  wrapping.
- **It records a FAIL verdict, it never blocks the payment.** Witness mode: the FAIL acta is signed,
  appended, the ledger posts the amount, and the HTTP answer has the same status as a
  `PER_DAY_MAX_EXCEEDED` acta. No new refusal of an action and no seventh rule.
- **Acta format.** A mandate that declares the month cap makes the acta `agent-notary-acta/v5`. The v5
  tail gains a segment tagged `v5-month-cap` (`perMonthMaxMinor`, `capTimeZone`, the total and the month
  key) only when the cap is declared, so N7-only and N5 v5 actas keep exactly their bytes, and a
  control-free acta is still `agent-notary-acta/v4`, byte for byte. The offline verifier and
  `acta-verify-cli` re-derive the verdict from the recorded total; an edited total fails verification.

### Limits of N1 (what the code does, stated plainly)

- **Month only.** No week, no quarter, no custom period.
- **Splitting across the month boundary evades it.** USD 80,000 on the last evening of September and USD
  80,000 on the first hour of October each pass a USD 100,000 monthly cap. That is N5's job: declare a
  rolling window as well and the second payment is recorded as `ROLLING_WINDOW_MAX_EXCEEDED`.
- **It only sees the actions the client sends.** An agent that never reports a payment is not counted.
- **A restart resets the month to zero.** The entries live in memory in `ActaStore`. A restart in the
  middle of a month forgets the month so far (under-counts, the unsafe direction).
- **The offline verifier trusts the recorded total and month key.** It does not re-count the month from
  the chain, nor re-derive the key from the timestamp (the same trust class as the per-day total); both
  values are under the hash and the signature.
- **First failing clause wins.** An action that already fails an earlier clause (for example
  `PER_DAY_MAX_EXCEEDED` or `ROLLING_WINDOW_MAX_EXCEEDED`) carries that code, not the month one; its month
  total is still recorded.
- **Refunds count.** A positive-amount `refund` counts toward the month like any action; the action type
  is declared by the client.
- **Currency.** Caps are raw minor units per currency; an agent splitting across currencies is not summed.
- **Not a gate.** It detects and records; stopping the payment would need gate mode, a later phase.

## Control N6: a cap per counterparty, per period (since 2026-09-25)

The per-transaction, per-day and per-month caps say nothing about WHO receives the money. Three payments of
USD 8,000 to `seller-d4` in one month each pass a USD 10,000 per-transaction cap and a USD 50,000 daily cap,
although USD 24,000 went to one payee whose budget is USD 20,000 a month. N6 is that per-payee budget.

- **How to turn it on.** Register (or amend) a mandate with `"perCounterpartyMaxMinor"` (minor units) and
  `"perCounterpartyPeriod"`, which must say explicitly which period applies: `CALENDAR_MONTH` (the month is
  read in `"capTimeZone"`, the same field N1 uses, which is then required) or `ROLLING` (with
  `"perCounterpartyRollingSeconds"`, from 1 second to 31 days). All three absent = off. Registration refuses
  (HTTP 400, nothing registered) every other combination with `MANDATE_COUNTERPARTY_CAP_INVALID`: a cap at
  or below zero or without a period, a period or seconds without a cap, a period spelled any other way (it is
  case-sensitive), `CALENDAR_MONTH` without a zone `ZoneId` accepts or with rolling seconds, `ROLLING` without
  seconds, with seconds at or below zero or with more than 31 days. A zone next to a `ROLLING` cap and no
  month cap is refused like any lone zone (`MANDATE_CAP_TIMEZONE_INVALID`). An amendment replaces the whole
  mandate.
- **What the total is, exactly.** For the same principal (after `normalizeId`), the same `mandateId` (all its
  versions), the same currency AND the same counterparty after `normalizeId` (so `seller-d4`, ` Seller-D4 `
  and `SELLER-D4` are one payee): every positive-amount action this notary witnessed in the declared period,
  plus the current one. `CALENDAR_MONTH` is the calendar month of the notary receive time in `capTimeZone`
  (02:00 UTC on 1 October counts into September for a Buenos Aires mandate); `ROLLING` is the last
  `perCounterpartyRollingSeconds` of notary receive time, lower edge exclusive (the N5 convention). Keyed by
  the notary clock, never by the client's `occurredAt`. Actions that failed a check still count (money that
  moved, moved). The entries are kept for every mandate, so a cap switched on by an amendment sees the
  earlier versions' actions.
- **What it records.** Checked inside `MANDATE_RESPECTED`, LAST, after the calendar-month code: total over the
  cap -> FAIL `PER_COUNTERPARTY_MAX_EXCEEDED`. The notary's own `counterpartyPeriodTotalMinorIncludingThis`
  (and, for `CALENDAR_MONTH` only, `counterpartyPeriodKey`, for example
  `2026-09@America/Argentina/Buenos_Aires`) is recorded in the acta whatever the verdict. The sum saturates at
  the largest long instead of wrapping.
- **It records a FAIL verdict, it never blocks the payment.** Witness mode: the FAIL acta is signed,
  appended, the ledger posts the amount, and the HTTP answer has the same status as a
  `PER_DAY_MAX_EXCEEDED` acta. No new refusal of an action and no seventh rule.
- **Acta format.** A mandate that declares the cap makes the acta `agent-notary-acta/v5`. The v5 tail gains a
  last segment tagged `v5-counterparty-cap` (`perCounterpartyMaxMinor`, `perCounterpartyPeriod`,
  `perCounterpartyRollingSeconds`, `capTimeZone`, the total and the key) only when the cap is declared, so N7,
  N5 and N1 v5 actas keep exactly their bytes, and a control-free acta is still `agent-notary-acta/v4`, byte
  for byte. The offline verifier and `acta-verify-cli` re-derive the verdict from the recorded total; an
  edited total, or an edited zone, fails verification.

### Limits of N6 (what the code does, stated plainly)

- **A lookalike spelling is a different payee.** `normalizeId` folds case, whitespace, format characters and
  NFKC forms, but NOT confusables: `seller-d4` written with the Unicode hyphen U+2010, or with a Cyrillic `e`
  (U+0435), is a different payee with its own total, so an agent that varies the spelling splits the total
  (under-counts, the unsafe direction). With a counterparty allow-list, an unlisted spelling is recorded as
  FAIL `COUNTERPARTY_NOT_ALLOWLISTED` instead (still not blocked).
- **It only sees the actions the client sends.** An agent that never reports a payment is not counted.
- **A restart resets every per-counterparty total to zero.** The entries live in memory in `ActaStore`
  (under-counts, the unsafe direction).
- **Memory.** One small entry per positive-amount action is kept per (principal, mandate, currency,
  counterparty) bucket for up to 32 days, for every mandate, evicted on the next ingest to the same bucket; a
  payee that is never paid again keeps its last entries until a restart.
- **The offline verifier trusts the recorded total and key.** It does not re-count them from the chain, nor
  re-derive the key from the timestamp (the same trust class as the per-day total); both are under the hash
  and the signature.
- **First failing clause wins.** An action that already fails an earlier clause (for example
  `PER_DAY_MAX_EXCEEDED` or `PER_MONTH_MAX_EXCEEDED`) carries that code, not the N6 one; its N6 total is still
  recorded.
- **A calendar cap is evaded by splitting across the month boundary**, as for N1; declare `ROLLING` instead.
- **Scope.** Per principal, per mandate id and per currency: the same payee paid under two mandates, or in two
  currencies, has two totals. Refunds count toward the total like any action (the action type is declared by
  the client).
- **Not a gate.** It detects and records; stopping the payment would need gate mode, a later phase.

## Acta validation: the schema and the Java parser agree (T-FZ-01, 2026-10-12)

The acta JSON Schema (`schemas/current/fidez-acta.schema.json` and the schemas it references) and the Java parser
(`ActaJson.fromJson`, then the format gate `ActaCanonical.formatRejectionReasonOrNull`) refuse the same files. The
agreement is asserted both ways by `ActaStrictParseSchemaAgreementTest` (schema verdict equal to Java verdict, on
signed documents, with the named refusal code on the refused side and a case that both accept on the other side) and by
`FidezSchemasNumberBoundsTest`, and row by row by `ActaVerifierProbeSetAgreementTest`: the independent verifier's
64-row probe set of 2026-10-12, which found hour `24` and second `60` accepted by Java only. Every one of those rows now
gives the same verdict on both sides, the expected one, with the named reason on the refused side. The agreement is
asserted for the classes these tests generate; it is not a proof over every possible file. What the verifiers of
2026-10-06 and 2026-10-12 found and what was done:

- **Integers (A1).** Every `type: integer` states its range: int64, or int32 where the Java record reads an `int`
  (`version`, `mandateVersion`, `rollingWindowCountIncludingThis`, `rollingWindowMaxCount`). `1e19`,
  `9223372036854775808` and `-9223372036854775809` are refused by both (Java: `ACTA_JSON_TYPE_MISMATCH`).
- **`1e-100000000` is refused as not an integer, and the schema verdict on a number is DEFINED over exact decimals.**
  JSON Schema cannot see how a number is spelled, and a validator that parses numbers as binary doubles reads
  `1e-100000000` as `0` (an integer) and accepts it. `FidezSchemas.parse` (and `violationsInFile`) therefore reads
  numbers as exact decimals and normalises them (`FidezSchemas.exactNumbers`): an integral value becomes an integer
  (clamped to +/-10^30 beyond 30 digits, so `1e100000000` is out of range without ever being materialised), a fraction
  stays a decimal and fails the integer type. The pinned validator (networknt 1.4.3) accepts an exponent-form decimal
  such as `1e19` against `maximum` when it is handed the raw decimal; that is why the normalisation exists.
  **Documented exception:** a caller that hands `FidezSchemas.violations(name, JsonNode)` a tree it parsed itself with
  a default Jackson mapper gets the double reading (`1e-100000000` is `0`, accepted). Java stays stricter there and
  refuses it. Use `FidezSchemas.parse`.
- **Exponents beyond the decimal scale (D2, 2026-10-12).** `1e-2147483648`, `1e2147483649` and `100e2147483647`
  made the schema side THROW (`NumberFormatException`, `ArithmeticException`) instead of naming a refusal. They are now
  named refusals on both sides (schema: `maximum` / `minimum` beyond the range, `integer expected` for a non-zero
  fraction; Java: `ACTA_JSON_TYPE_MISMATCH`), and a zero mantissa (`0e-2147483648`) is the integer `0` on both sides.
- **Number literals beyond the reader's limit, and text that is not JSON (D3 and X01, 2026-10-12).** The JSON reader
  refuses a number of more than 1000 digits (a 1001-digit integer, a 1010-character decimal worth `9223372036854775807`).
  That is valid JSON, and both sides used to fail it without a name: the schema side THREW `UncheckedIOException`, Java
  said "Could not parse acta JSON" with no code. Now both refuse it with a reason. Schema: the number is read as a value
  beyond every range (never converted), so it is the usual `maximum` / `minimum` violation at its field (a text field
  names its type). Java: `ACTA_JSON_TYPE_MISMATCH`. Text that is not JSON at all (`12.`, a truncated file, a depth bomb)
  is one violation at the root (`$: not parseable JSON (line, column): ...`) on the schema side, and Java answers the new
  code `ACTA_JSON_NOT_PARSEABLE`. `FidezSchemas.violations(String)` and `violationsInFile` return that violation instead of
  throwing; `FidezSchemas.parse(String)` still throws `UncheckedIOException` for text that is not JSON, because
  `FidezClient` relies on it, and a file that cannot be READ still throws. Asserted row by row (both sides, named) in
  `ActaVerifierProbeSetAgreementTest`.
- **Date-times (A2).** Every `format: date-time` also carries the `pattern` Java accepts: `T` (or `t`) separator, `Z`
  (or `z`) or a `+hh:mm` / `-hh:mm` offset, `-00:00` refused, no leading or trailing whitespace of any kind (the
  pattern ends with `(?![\s\S])`, not `$`, so a trailing newline does not slip through). A space separator and a trailing
  space, tab or newline are refused by both (Java: `ACTA_JSON_DATE_TIME_FORMAT`). **Hour `00`-`23`, minute and second
  `00`-`59` (D1, 2026-10-12),** in the pattern and in Java: `T24:00:00` and any second `60`, a genuine leap second
  included, are refused by both. Before, Java read `24:00:00` as the next midnight and `:60` as `:59`, so a same-instant
  respelling of a signed acta verified PASS offline while the schema refused the file.
- **Refusal events (A4).** An acta whose `event.actionType` is `refusal` must carry the `refusal` object. The schema
  requires it (last top-level `allOf` entry), the format gate refuses its absence with `ACTA_FORMAT_UNSUPPORTED:
  ACTA_REFUSAL_OBJECT_MISSING`, and ingest (`POST /api/actions`) answers `400 REFUSAL_FACTS_MALFORMED` before anything
  is posted, so the notary never mints a refusal-typed event without it. The request schema
  (`fidez-action-event-request.schema.json`) carries the same rule since 2026-10-12, so the SDK refuses such a request
  before sending it.
- **Request date-times (N5, 2026-10-12).** The four `format: date-time` properties of the request schema (`occurredAt`,
  `railTimestamp`, and `approvedAt` / `validUntil` of `humanApproval`) carry the same pattern as the acta schemas. Before,
  `format` alone accepted `2016-12-31T23:59:60Z`, a space separator and a trailing space in a request that the receipt
  would later refuse to spell (hour `24`, minute `60` and `-00:00` were already refused by `format`); the SDK now refuses
  them before sending. A request instant with a `Z`, `+hh:mm` or `-hh:mm` offset
  (not `-00:00`), hour `00`-`23`, minute and second `00`-`59`, is unchanged.
- **Contract change, 2026-10-12 (read this if you validate or produce actas).** Since this change the published acta
  schemas (`schemas/current`: the four acta-reachable files, and the request schema since the N5 fix) AND the offline
  verifier refuse hour `24` and second `60`, a genuine leap second (`2016-12-31T23:59:60Z`) included. Before, the schema
  `format` and the old pattern accepted a leap second, and Java accepted `:60` (read as `:59`) and `24:00:00` (read as the
  next midnight). The reason is that the tightening is the safe direction for a notary: one signed instant now has one
  accepted spelling, and the schema and the verifier agree on every spelling, so a respelled file can no longer verify
  PASS while the schema refuses it. The notary's own timestamps come from `java.time.Instant`, whose text never has
  hour 24 or second 60; a client that wrote a leap second must send `23:59:59Z` or the next `00:00:00Z`. The `$id` and
  `actaFormatVersion` are unchanged. The project keeps no schema or SDK version constant (only the Maven project version
  `0.1.0-beta1`, not bumped for this), so the change is dated in `CHANGELOG.md`.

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
- **Single notary key, no HSM/KMS. The private key FILE is passphrase-encrypted since 2026-09-26**
  (section "The key file passphrase" above, with its own limits). Encryption protects the file at
  rest only: the decrypted key lives in the notary's memory while it runs, and **full-disk encryption
  is still what protects whatever the migration could not erase** (old plaintext sectors, older
  plaintext copies). A key file kept UNENCRYPTED behind `AGENT_NOTARY_ALLOW_PLAINTEXT_KEY=true` is
  protected by full-disk encryption alone, exactly as before. Since 2026-09-20 the file is tightened to owner-only (`rw-------`) where the filesystem supports POSIX
  permissions; on Windows/NTFS, where the key ceremony actually runs, no POSIX permissions exist and
  the app SAYS SO on every start (`Notary private key file permissions: NOT_HARDENED: ...`) instead
  of implying a protection it does not have. A real answer - an HSM, a KMS, or an OS keystore - is
  Phase 2 work.
- **A half key pair is now a refusal to start, not a silent new identity.** Until 2026-09-20 a key
  directory holding only one of the two files made the notary mint a FRESH pair and carry on, so a
  private key lost to a partial restore or an interrupted copy silently changed the notary's
  identity and every acta signed before that moment stopped verifying against the published
  fingerprint. Exactly one half present is now an `IllegalStateException` at startup naming both
  files. An EMPTY directory still mints a pair, which is what the key ceremony and the demo need.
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
  approvalRequiredThresholdMinor, approverAllowList, openingBalanceMinor, createdAt,
  newCounterpartyRequiresApproval, rollingWindowSeconds, rollingWindowMaxMinor, rollingWindowMaxCount, perMonthMaxMinor,
  capTimeZone, perCounterpartyMaxMinor, perCounterpartyPeriod, perCounterpartyRollingSeconds). Since 2026-09-24
  `POST /api/mandates` needs the principal's own API key, so a caller registers mandates only for the
  principal its key is bound to; but an API key authenticates a CALLER, it does not sign a mandate, and
  whoever holds the principal's key (its agent included: there is one key tier per principal) can register
  any mandate for that principal. Nothing later in the chain can tell an authorised mandate from one
  registered with a leaked key — every acta's guarantee is therefore conditional on the key having been
  held only by someone you trust. Closing this needs a principal signing key and a registration
  countersignature; it is Phase 1/2 work and is NOT in beta-1.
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
- **`railTimestamp` plausibility is a COARSE 7-day guard, not settlement verification (changed
  2026-09-17).** Until this build the rail's own timestamp was recorded and never checked at all: a
  confirmation stamped 60 days before the action it claimed to settle passed `RAIL_MATCH` and bought the
  acta an `ATTESTED` grade (case RM-6). A gap larger than 7 days in either direction now fails
  `RAIL_TIMESTAMP_IMPLAUSIBLE`. The window is deliberately wide because rails batch and back-date, so it
  separates "settled the next business day" from "settled two months before the agent decided" — it does
  NOT verify that the settlement is the right one. A rail that supplies no timestamp (most of them) is
  not refused, and the verdict says the settlement instant went unchecked.
- **Currency codes are compared exactly, so `usd` is not `USD`.** A legitimate integration sending a
  lowercase currency code against a mandate allowing `USD` fails `CURRENCY_NOT_ALLOWED`. Safe direction,
  but it is a false FAIL and will break real gateway payloads (case PASS-4, still open). Unlike
  counterparty and principal identifiers, currency is NOT normalised.
- **Idempotency needs EITHER a `clientActionRef` OR a rail transaction id (changed 2026-09-17; key and
  conflict rule fixed 2026-09-19).** Send a `clientActionRef` — your own key for this action — and a
  byte-identical repeat under the same (principal, mandate, clientActionRef) returns the ORIGINAL acta,
  with no second ledger effect and no second day-bucket increment. It is optional and it is inside the
  signed facts. **The key is scoped per MANDATE and the ref is opaque bytes**: one principal's
  `invoice-1` under two mandates is two actions, and `INVOICE-1` is not `invoice-1` (until 2026-09-19
  both collapsed onto the first acta). **A repeat of the same key with DIFFERENT action content**
  (mandate id or version, action type, counterparty, amount, currency, rail reference, intent hash,
  `occurredAt`) **is REFUSED — HTTP 409 `CLIENT_ACTION_REF_REUSED`, nothing posted, no acta** (until
  2026-09-19 it silently returned the first acta and the second action was never witnessed). A repeat
  that only ADDS evidence (a rail confirmation) is the same action and returns the original — see the
  late-rail limit below. **Without a ref, and without a rail transaction id, a retried
  `POST /api/actions` still produces a second acta and a second debit**, which is exactly what a
  timeout-and-retry does to any HTTP client. Send the ref.
- **A string that is not well-formed UTF-16 is refused at ingest, `INGEST_FIELD_MALFORMED` (added
  2026-09-19).** Every client string that reaches the signed facts (identifiers, currency, rail
  reference, intent hash, `clientActionRef`, rail-confirmation and approval fields, and every string a
  mandate carries) is checked for unpaired surrogates and refused with a 400 by name. Reason: the UTF-8
  encoder silently turns an unpaired surrogate into `?`, so a lone surrogate and a literal `?` hashed
  identically under v3 (measured 2026-09-17, attack V6). The canonical encoding now refuses such a
  string instead of substituting, and the two HTTP entry points refuse it first so the mistake is a 400
  at the request that made it, not a 500 later. Well-formed non-ASCII text, including astral characters
  such as emoji, is unaffected.
- **A TAIL-truncated chain is still invisible without a published head (narrowed 2026-09-17).**
  `ChainAuditor` now requires `chainSeq` to run 1..N with no gaps, so a record deleted from the MIDDLE, a
  reordering, or a missing genesis record all fail `CHAIN_SEQ_NOT_CONTIGUOUS` — at the previous build a
  3-record log with its middle record removed audited as intact. What it still cannot see is the TAIL
  being dropped, because 1..N-1 is contiguous. The audit therefore publishes `expectedHeadSeq`, and only
  a head published somewhere the attacker does not control closes this. Over HTTP (`GET
  /api/actas/audit-chain`, since 2026-09-24 round 3) every total is the CALLER'S OWN: `checkedCount` counts
  the caller's links, `expectedHeadSeq` is the chainSeq of the caller's newest stored acta (`0` if none), and
  `brokenAtSeq` is named only when the broken link is the caller's; `state` and `intact` stay the whole
  chain's verdict. A key holder compares that head with the newest acta it holds. These totals no longer
  count other principals' actas, but the chain LENGTH is still visible: `chainSeq` is ONE sequence shared by
  all principals (signed into every acta, and the audit requires 1..N with no gap), so the `chainSeq` of each
  acta a caller writes - in the `POST` response, in the acta, and as its own `expectedHeadSeq` - tells it how
  many actas all principals together had at that moment, and the gap between two of its own actas is how
  many other actas were written in between (not whose). Per-principal sequences would change the signed acta
  and the chain rule, so they are not part of the round-3 fixes. An EMPTY log now returns a
  distinct `EMPTY` state with `intact=false`, instead of the `intact=true, checked=0` that made "the
  chain is intact" vacuously true for a wiped store.
- **Conservation is checked per RECORD, never per PERIOD.** `LedgerBook` exposes `allPostings()` but
  nothing ever sums the book, so spec clause 4.1's "per period" conservation is not implemented.
- **Timestamp monotonicity across the chain is never checked.**
- **No UI, no TLS** — by design, this is a beta-1 backend only. Combined with the unsigned mandates
  above, beta-1 still assumes a trusted network perimeter.

- **API keys, not a full auth stack (since 2026-09-24), and the service still binds to 127.0.0.1.** Every
  endpoint except `GET /api/notary/public-key` requires a per-principal API key (see "API keys" above) and
  returns only that principal's data. What this does NOT give you: no TLS (a key and the data cross the wire
  in clear text, so `application.yml` keeps `server.address: 127.0.0.1` and a test asserts it on the packaged
  resource; **do not change that line to make a demo reachable over a network** without a TLS-terminating
  proxy in front); one key tier per principal (the principal-versus-agent split of the SDK interface design
  is not built, so an agent holding its principal's key can also register and amend mandates); keys are
  loaded at startup only (rotation = restart); no rate limiting. **Equal-404 rule (since 2026-09-24, round 3):**
  another principal's acta or mandate - read, named by an action (`POST /api/actions`) or amended (`POST
  /api/mandates/{id}/amend`) - answers exactly like an id that does not exist: the same `404`, the same body
  (for an action or an amendment: `MANDATE_NOT_FOUND`, byte-identical, same headers), and nothing is posted,
  amended or reserved. So the status and body of a read or a write add nothing about whether an id exists
  (until round 3 an action on another principal's mandate answered `403`, and until the round-3 gate fix an
  amendment did too). **Mandate ids are OPAQUE since round 5 (2026-09-25, S65b):** each id is 128 random bits from
  `SecureRandom`, rendered `mandate-<32 lowercase hex>`. Until round 4 they came from ONE global counter
  (`mandate-1`, `mandate-2`, ... shared by all principals), so the id a key holder got back revealed how many ids
  had been issued to everybody (an upper bound on registrations) and made every lower id guessable; the equal-404
  rule hid whether a guess existed, not the count (measured then: after A registered `mandate-1`..`mandate-3`, B's
  first registration returned `mandate-4`). A random id reveals neither: one guess hits any of N registered ids with
  probability N×2^-128, and consecutive registrations carry no order (`MandateRegistryOpaqueIdTest`: 1,000 ids, all
  distinct, none numeric, 400-600 ascending consecutive pairs where a counter gives 999; a guess derived from a
  caller's own id answers byte-for-byte like a missing id, `ReadAuthorizationHttpTest`). Wire shape: the field is
  still a string with the `mandate-` prefix; no schema puts a pattern on it; the SDK and both demo scripts read it
  back opaquely. **No migration:** the store is in-memory (see "In-memory store" above), so no id exists on disk
  in the old shape; a client that had parsed the number (none in this repo) must stop. A refused registration
  registers nothing, checked against the registry's own count rather than the id: a `null` entry in EACH of the four
  lists (`allowedCurrencies`, `counterpartyAllowList`, `counterpartyDenyList`, `approverAllowList`), at registration
  and at amendment, answers `400 INGEST_FIELD_MALFORMED` naming the list (`MandateNullListEntryRefusalHttpTest`,
  round 5; round 4 had covered two lists). Other failure modes after validation were not exercised. Response TIMING (measured by the round-5 gate on
  loopback, one Windows host, 2026-09-25, with the opaque ids; n=1000 requests per arm after 300 warm-up requests,
  arms interleaved and rotated): another principal's mandate minus a missing id, +7 µs on actions and +20 µs on
  amend; one missing id minus another missing id, -38 µs on actions and -6 µs on amend. Positive control: a 100 µs
  delay planted on the another-principal path (then reverted) was measured as +116 µs on actions and +108 µs on
  amend, so a difference of that size is detected. So no timing leak is detectable at that sample size;
  differences below about 40 µs cannot be excluded (the action route does more lookups for another principal's
  mandate than for a missing one). The earlier figures (n=30 per case, taken on the counter ids before round 5)
  are superseded. An amendment that
  names another principal in its body is `403` whether or not the id exists. `GET /api/actas/audit-chain`
  returns only the caller's own totals (see the tail-truncation item above). An acta witnessed for a mandate
  VERSION that does not exist carries the `UNKNOWN` placeholder and, after the `POST` that returned it, can be
  read by no key. The Tomcat raw-request loggers are pinned to INFO in `application.yml` because at
  DEBUG/TRACE they print the `Authorization` header. **Log-settings refusal (since 2026-09-24, round 3):** the
  notary REFUSES TO START (exit code 1, "APPLICATION FAILED TO START ... REFUSING TO START: unsafe request
  logging", naming the offending loggers) when any logger under `org.apache.coyote`,
  `org.apache.tomcat.util.net` or `org.apache.tomcat.util.http` is at DEBUG or TRACE - a CHILD logger
  included, however it is set: a `LOGGING_LEVEL_*` environment variable, `-Dlogging.level.*`,
  `--logging.level.*`, or a `logging.config` file - or when `spring.mvc.log-request-details=true` (which
  makes Spring MVC print the headers unmasked, whatever Tomcat's level). Each of those settings put the key in
  the log 13-21 times before this check. Since the round-3 gate fix it also refuses the Tomcat ACCESS LOG when
  `server.tomcat.accesslog.enabled=true` and `server.tomcat.accesslog.pattern` prints the `Authorization`
  header (`%{Authorization}i`, header name in any case), naming `server.tomcat.accesslog.pattern`; before, the
  notary started and wrote the key into the access-log file (1 hit per authenticated request, measured). The
  access log off (the default) is allowed. **Since round 5 (2026-09-25, S65b) it also refuses any pattern that writes the
  request line or the query string** - `%r` (the request line carries the query string) or `%q` - including the
  named patterns `common` (Spring Boot's default) and `combined`, which both contain `%r`; the refusal names
  `server.tomcat.accesslog.pattern` and the element. Why: an API key a client wrongly puts in the URL, with no valid
  `Authorization` header, is refused `401` and, until this round, still landed in the access-log file (1 hit per
  request, measured 2026-09-25); this refusal closes that ACCESS-log route only (see "What the guard does NOT
  cover" at the end of this item). So
  `server.tomcat.accesslog.enabled=true` alone now refuses to start (`theAccessLogWithItsDefaultPatternRefusesToStart`);
  to keep an access log, print the path without its query string, e.g. `%h %l %u %t "%m %U" %s %b` (`%U` is the
  path, `%m` the method; tested to start and serve, `theAccessLogWithAPathOnlyPatternStarts`). A `%{name}r`
  request-attribute element is not the request line and is allowed. Each of the four logging settings above has a
  does-not-fire twin since round 5 (the same setting at its safe value starts and serves an authenticated request
  with 0 key hits in the log), so the guard is shown to read the value, not the presence. Send the key only in
  the `Authorization` header, never in the URL. It runs once, at start-up, right after the logging system is
  configured and before the web server exists; this build ships no endpoint that changes a log level at
  runtime, and a level lowered inside the running process by other means is not re-checked.
  **What the guard does NOT cover - a key in the URL of a SERVED request (measured by the round-5 gate on
  loopback, one Windows host, 2026-09-25):** a key in the URL is refused `401` only when the request carries no
  valid `Authorization` header. Sent together with a valid header, the request is served (`200`), and at
  `logging.level.root=DEBUG` or `logging.level.org.springframework.web=DEBUG` Spring MVC's `DispatcherServlet`
  writes the URI with its query string, key included, to the APPLICATION log (1 hit per request; the refused
  `401` request was not logged). The start-up guard does NOT refuse either setting. Operator rule, NOT enforced by
  the guard: keep `logging.level.root` and `logging.level.org.springframework.web` (and any logger under it) at
  INFO while the notary serves real keys; TRACE, which prints at least what DEBUG prints, was not measured. This
  application-log route is disclosed, not closed in code.
- **The personal-data guard is a SHAPE check and is evadable (disclosed 2026-09-24, not widened).** Both the
  ingest field guard and the mandate-list guard (allow, deny and approver lists) refuse only an e-mail, an
  IBAN (mod-97) and a card number (Luhn) in their plain written forms. The same values written with dots,
  a non-breaking space, a zero-width character, full-width characters, or an e-mail written with "(at)"
  instead of "@" pass BOTH guards equally. Widening the guard (and adding CBU/CVU, alias and wallet shapes)
  is an open owner decision (A9); until then, the guard stops accidents, not someone determined to put
  personal data into an identifier.
- **Identifier normalisation is pinned, and it deliberately does NOT fold homoglyphs (changed
  2026-09-17).** Identifiers are compared after NFKC, stripping every Unicode whitespace and format
  character, then case-folding. Until this build `String.trim()` stripped only characters `<= U+0020`, so
  with `scammer-x` on a deny list, an NBSP-padded, an ideographic-space-padded and a
  zero-width-space-suffixed spelling of the same string all PASSED. Fullwidth spellings now fold too
  (NFKC). What deliberately does NOT fold: a Cyrillic homoglyph and the `U+2010` HYPHEN remain DIFFERENT
  identifiers from their ASCII lookalikes, because folding confusables would silently merge two genuinely
  distinct legal entities — a worse defect than the one it fixes. Confusable-skeleton detection is open.
- **An ingest is refused outright if an identifier is really personal or payment data.** A
  `counterpartyId`, `approverId` or `principalId` that is an e-mail address, a mod-97-valid IBAN or a
  Luhn-valid 13-19 digit card number is refused with `IDENTIFIER_LOOKS_LIKE_PERSONAL_DATA` (HTTP 400):
  nothing is posted and no acta is emitted. **This is not PII detection**: a name, a phone number, a
  national id or a postal address all pass. It catches the three shapes that are unambiguous, common and
  severe, because an acta is permanent and hash-chained and the chain cannot forget.
- **A FAILING acta still returns HTTP 201.** A client that checks only the status code treats a refused
  payment as accepted; the verdicts in the body are the answer. Deliberately unchanged in this pass —
  it is a client-contract decision, not a hardening one. Note the contrast with the refusals above, which
  are 400s (409 for a re-used `clientActionRef`): an action that VIOLATES a rule is witnessed, an input
  that is not a well-formed action is not.
- **The stored acta carries NO `CHAIN_CONTINUITY` verdict, by design (changed 2026-09-17).** A freshly
  sealed acta cannot check its own chain link — there is no independent source at sealing time — so it
  carries `CHAIN_CONTINUITY_UNVERIFIED` and reports `CHAIN_CONTINUITY` in `unperformedChecks()`. **Do not
  compute "all six invariants passed" by ANDing `verdicts[].pass`**: that boolean is `true` for an honest
  acta whose chain link nobody has checked. Read `unperformedChecks()`, and get the real check from
  `ChainAuditor.audit` (server-side, whole log) or by passing the preceding acta to the offline verifier.
- **A late rail confirmation cannot be attached to an existing acta.** The evidence grade is fixed at
  sealing time. Re-submitting the action with the confirmation attached is a SECOND economic action: it
  debits the principal twice, consumes the daily cap twice, and leaves two actas that nothing links
  (`LateRailPromotionCharacterizationTest` asserts all three). With a `clientActionRef` the double debit
  disappears but the grade does not rise either — the confirmation is silently discarded. The fix is a
  grade-amendment record (`supersedesActaId`, `gradeBefore`/`gradeAfter`, no ledger effect) and it is not
  built. Until it is: submit each action ONCE, with the confirmation if you have it, and accept
  `DECLARED` if you do not.
- **The canonicalization defect that forced the v3 format bump (fixed 2026-09-17).** Formats v1 and v2
  built the signed byte string by joining unescaped field values with `|`, and rendered sets by
  comma-joining INSIDE one of those fields. That encoding is not uniquely decodable, and it was measured
  end to end on the shipped `acta-verify.jar` under a correctly pinned key: an acta with
  `railReference="0xREALRAILTX|sha256:AAAA"` / `agentIntentHash="sha256:BBBB"` and a REWRITTEN copy with
  `railReference="0xREALRAILTX"` / `agentIntentHash="sha256:AAAA|sha256:BBBB"` produced the identical
  `coreHash`, the identical sealed hash, the identical signature, and `OVERALL: PASS` exit 0 on BOTH
  files. A deny list `{"scammer-x","vendor-z"}` was likewise indistinguishable from
  `{"scammer-x,vendor-z"}`, so an acta could display a list the principal never signed. **Every field is
  now length-prefixed** (`9:scammer-x`), null is a distinct marker, and a set emits its element count, so
  the encoding is uniquely decodable by construction over every well-formed string (an unpaired
  surrogate is refused rather than encoded, see `INGEST_FIELD_MALFORMED` above). **v1 and v2 actas are refused by name with
  `ACTA_FORMAT_UNSUPPORTED`** rather than re-hashed, because a v2 signature proves less than it appears
  to. Any acta produced before 2026-09-17 20:25 must be re-notarized.
- **Notary timestamps are whole seconds, and they round UP.** `notaryTimestamp` and `railTimestamp` carry
  no sub-second part (a microsecond timestamp is a fingerprint that links actas across a leak). Rounding
  is upward, not truncation: rounding DOWN would let an action received 400 ms after a mandate amendment
  read as up to a full second BEFORE it, reopening the supersession race at second granularity. The cost
  is bounded by one second in each direction at a mandate's validity edges.
- **What the v3 privacy fields do and do NOT do.** Every acta carries a 256-bit `actaSalt` inside the
  signed facts, so a published `coreHash` is no longer a commitment an outsider can confirm by guessing a
  (principal, counterparty, amount) triple. The sealed hash commits to the SHA-256 DIGEST of the verdicts
  rather than their text, so walking a chain no longer discloses the amounts and counterparty ids carried
  in every later acta's verdict strings — and since 2026-09-19 the offline verifier recomputes that
  sealed hash over the `verdicts[]` array the file CARRIES and compares it to the re-derived set, so an
  edited verdict detail, flag or code on a stored acta fails `HASH_INTEGRITY` by name
  (`STORED_VERDICTS_MISMATCH` / `CHAIN_HASH_TAMPERED`). Until then the offline path never read the
  carried array: a forged `verdicts[]` under a valid signature printed `OVERALL: PASS` (measured
  2026-09-17, attack V7). Ledger identities are named `{scope, idRef, currency}` fields,
  and `bodyErasedAt` is reserved for a future erasure mechanism. **None of this makes an acta safe to
  hand to a COUNTERPARTY**: one acta still contains the principal's balance before and after, its spend
  so far that day, its caps, and the entire counterparty allow/deny list, all in plain text. Selective
  disclosure and salted counterparty commitments are designed, not built.
- **A mandate amendment may not be backdated (changed 2026-09-17).** `amend` closes the superseded version
  at the NEW version's `validFrom` and refuses a `validFrom` earlier than the amendment instant with
  `MANDATE_AMENDMENT_BACKDATED` (HTTP 400). Pass `validFrom: null` for "effective now". Previously the
  prior version was closed at `amendedAt - 1 ns` while the new version's `validFrom` came from the caller,
  so a backdated amendment made the two windows OVERLAP by up to a day, and a forward-dated one left a
  DEAD WINDOW in which no version authorised anything and every payment failed `MANDATE_NOT_YET_VALID`.

## Tests

`mvn test` runs the whole suite; **zero skipped, zero disabled** is a standing requirement, and no test
in this repo carries `@Disabled`, `@Ignore` or an `assumeTrue`.

- **`notary-core`** - the six invariants exhaustively (amount exactly at the limit, limit exceeded by one
  unit, expired mandate, counterparty on the deny list, missing approval, rail amount mismatch, tampered
  previous hash), plus a red-then-green regression test for every defect from the 2026-09-15 adversarial
  review (AV-1 approval binding, OD-1/OD-2 the overdraft leg-flip, MR-3 mandate closing on amendment,
  CC-6 the tautological chain check, MR-2 timestamp skew), plus the 2026-09-17 independent verification
  (finding A - three displayed-but-unsigned fields; finding C - the stored chain verdict; finding D - the
  decorative money-conservation check; RM-2/RM-3/CC-1; MR-5b/MR-6/MR-9/MR-10/OD-7), plus the ledger,
  mandate versioning, ML-DSA signing, JSON round-trip, chain auditing and PEM codec.
- **`notary-app`** - the same defects driven through the REAL ingest path a client reaches, plus the
  fail-closed key manager and the full REST flow.
- **`acta-verify-cli`** - the real CLI entry point, both outcomes, on real files on disk, including the
  pair-aware chain check and the trust-anchor pin firing all three ways.

Added by the 2026-09-17 20:25 beta-2 pass, each one a permanent guard for an open item of the
17:10 independent verification:

| test class | guards |
|---|---|
| `ActaCanonicalCollisionTest` | O1/O2 - the canonicalization collision (N9, N10), the verdict digest (A2), and that every verdict code is value-free (A3) |
| `ActaFormatVersionV3Test` | v1, v2 AND v3 actas refused BY NAME, v4 accepted (class name is stale: it predates the v4 bump of 2026-09-22) |
| `ActaV3PrivacyFieldsTest` | `actaSalt`, whole-second timestamps, named ledger identities, `bodyErasedAt`, `evidenceSource` - each present AND inside the signature |
| `InvariantVerifierUnicodeIdentityTest` | O3 - the invisible-character deny-list bypass, and what the normal form deliberately does NOT fold |
| `ApprovalNotaryClockTest` | O4 - an approval dated in the future of the notary clock |
| `RailTimestampPlausibilityTest` | O9 - a rail timestamp 60 days from the action it claims to settle |
| `ChainAuditorContiguityTest` | O6 - a deleted middle record, an empty log, and the tail-truncation residual |
| `MandateAmendmentWindowTest` | O7 - the window overlap and the dead window |
| `ActaStoreBeta2HardeningTest` | O5 - the cross-tenant approval-id namespace; `clientActionRef` idempotency; the refusals that fire before any ledger mutation |
| `LateRailPromotionCharacterizationTest` | a KNOWN, UNFIXED limit, asserted as characterization |
| `IdentifierPrivacyGuardTest` | the e-mail / IBAN / PAN ingest guard, both ways, with near-miss cases |
| `LoopbackBindingTest` | `server.address: 127.0.0.1` on the packaged resource, and the README disclosure |
| `ActaVerifyCliHeaderOrderTest` | O13 - the file's own claims never printed above the integrity verdict |
| `ActaTamperAdversarialTest#noInputPathEmitsSigned` | no input matrix (96 combinations) can emit the grade `SIGNED` |

Added by the 2026-09-19 pass, each one a permanent guard for a finding of the 2026-09-17 21:45
fresh-context re-verification:

| test class | guards |
|---|---|
| `StoredVerdictsSealedHashGateTest` | N1 - the carried `verdicts[]` array is gated by the sealed hash and the signature (detail / flag / code / removal, each on the JSON text) |
| `ActaCanonicalCollisionTest#changingOneVerdict_changesTheSealedHash_M3Guard` | N2 - the test mutant M3 should have failed: the verdict digest is inside the sealed hash, field by field |
| `ActaCanonicalUnpairedSurrogateTest` | N3 - an unpaired surrogate is refused by name, never collapsed onto `?`; the offline verifier fails closed on one |
| `MalformedIdentifierIngestGuardTest` | N3 at the two HTTP entry points: refused 400 before any mutation; a real astral character still goes through and verifies |
| `ClientActionRefContentAndScopeTest` | N4 - a re-used ref with different content is refused, nothing moves; N5 - the key is per mandate and the ref is opaque |
| `IngestRefusalHttpStatusTest` | N4 - the 409 / 400 mapping, both branches |

Every one of these fires BOTH ways where an outcome pair exists: the fix-and-the-guard, not just the fix.
