# Changelog

The project keeps no separate schema or SDK version constant: the only version is the Maven project version
(`0.1.0-beta1`), and the acta format versions (`agent-notary-acta/v4`, `/v5`) in `actaFormatVersion`. Changes to what the
published schemas and the verifier accept or refuse are therefore dated here, newest first.

## 2026-10-12 (T-FZ-01, rounds 2 and 3)

### Contract change: hour 24 and second 60 are refused (round 2, D1)
The acta-reachable schemas (`fidez-acta`, `fidez-action-event-core`, `fidez-human-approval`, `fidez-mandate-snapshot`)
and the Java verifier (`ActaJson`) refuse hour `24` and second `60`, a genuine leap second (`2016-12-31T23:59:60Z`)
included. Before, the schema accepted a leap second and Java accepted `:60` (read as `:59`) and `24:00:00` (read as the
next midnight), so a same-instant respelling of a signed acta verified PASS offline. Safe direction for a notary: both
sides agree, and one instant has one accepted spelling. `$id` and `actaFormatVersion` are unchanged.

### Contract change: the request schema follows (round 3, N5)
`fidez-action-event-request.schema.json` carries the same date-time pattern on `occurredAt`, `railTimestamp`, and
`humanApproval.approvedAt` / `validUntil`: hour `00`-`23`, minute and second `00`-`59`, no space separator, no `-00:00`,
no surrounding whitespace. Before, `format` alone accepted a genuine leap second, a space separator and a trailing space.
`FidezClient` refuses such a request before sending it.

### Refusals that now carry a name (rounds 2 and 3)
- Exponent beyond the decimal scale (`1e-2147483648`, `100e2147483647`): named on both sides (round 2, D2).
- Number literal of more than 1000 digits, and text that is not JSON: `FidezSchemas.violations(String)` and
  `violationsInFile` return a violation instead of throwing (round 3, D3 and X01); Java answers `ACTA_JSON_TYPE_MISMATCH`
  for the long number and the new code `ACTA_JSON_NOT_PARSEABLE` for text that is not JSON.
  `FidezSchemas.parse(String)` is unchanged and still throws `UncheckedIOException` for text that is not JSON.
- A refusal-typed request without the `refusal` object is refused by the request schema (round 2, N1).
