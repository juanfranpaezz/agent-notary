#!/usr/bin/env bash
# Agent Notary — Phase 0 beta-1 demo.
#
# Reproducible from a clean clone with:
#   mvn -q package
#   demo/run-demo.sh
#
# Registers one mandate (per-transaction max 100.00 USD, per-day max 250.00 USD, currency USD,
# one denied counterparty), submits three actions where the THIRD violates the per-transaction limit,
# prints the three actas, and runs the offline verifier CLI on all three: PASS, PASS, FAIL (rule named).
#
# Requires: curl, jq, and a Java 21 runtime resolvable via $JAVA_HOME (falls back to `java` on PATH,
# and checks the major version either way — see PLATFORM NOTE below).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
OUTPUT_DIR="$REPO_ROOT/demo/output"
APP_JAR="$REPO_ROOT/notary-app/target/notary-app-0.1.0-beta1.jar"
CLI_JAR="$REPO_ROOT/acta-verify-cli/target/acta-verify.jar"
PORT="${DEMO_PORT:-8089}"
BASE_URL="http://localhost:$PORT"

# PLATFORM NOTE: on this machine the bare `java` on PATH resolves to a JDK 17 install, but this project
# targets Java 21 bytecode. $JAVA_HOME on this machine points at a real Java 21 JDK. We prefer $JAVA_HOME
# when set, and either way we check the resolved binary's major version before using it, so a
# version mismatch fails loudly here instead of producing an opaque
# "UnsupportedClassVersionError" later.
if [ -n "${JAVA_HOME:-}" ] && [ -x "$JAVA_HOME/bin/java" ]; then
  JAVA_BIN="$JAVA_HOME/bin/java"
else
  JAVA_BIN="java"
fi
JAVA_VERSION_LINE="$("$JAVA_BIN" -version 2>&1 | head -1)"
if ! echo "$JAVA_VERSION_LINE" | grep -Eq '"(21|2[2-9]|[3-9][0-9])'; then
  echo "ERROR: resolved java ($JAVA_BIN) is not Java 21+: $JAVA_VERSION_LINE" >&2
  echo "Set JAVA_HOME to a Java 21 JDK and retry." >&2
  exit 1
fi

for cmd in curl jq; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: this demo requires '$cmd' on PATH." >&2
    exit 1
  fi
done

if [ ! -f "$APP_JAR" ] || [ ! -f "$CLI_JAR" ]; then
  echo "ERROR: build artifacts not found. Run 'mvn -q package' from the repo root first." >&2
  echo "  expected: $APP_JAR" >&2
  echo "  expected: $CLI_JAR" >&2
  exit 1
fi

rm -rf "$OUTPUT_DIR"
mkdir -p "$OUTPUT_DIR"

# The notary key lives OUTSIDE the repo, in a fresh temp directory for this demo run (a real deployment
# would point this at a durable, backed-up location). NotaryKeyManager fails closed if this is unset.
KEY_DIR="$(mktemp -d)"
export AGENT_NOTARY_KEY_DIR="$KEY_DIR"
export AGENT_NOTARY_ALLOW_PLAINTEXT_KEY=true   # throwaway demo key only: the explicit plaintext opt-in; never for a real notary key

# Since 2026-09-24 the notary refuses to start without an API key and answers 401 to any request without
# one. The demo generates a RANDOM key for its one principal on every run (there is no fixed key in this
# repo), hands it to the notary through the environment, and sends it on its own requests as a header read
# from stdin (curl -H @-), so it never appears on a command line. It is never printed.
DEMO_API_KEY="$(head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n')"
export FIDEZ_API_KEYS="acme-corp=$DEMO_API_KEY"
echo "clave de demo generada, no reutilizar"
auth_header() { printf 'Authorization: Bearer %s\n' "$DEMO_API_KEY"; }

APP_LOG="$OUTPUT_DIR/notary-app.log"
echo "Starting the notary service on port $PORT (log: $APP_LOG, keys: $KEY_DIR)..."
"$JAVA_BIN" -jar "$APP_JAR" --server.port="$PORT" > "$APP_LOG" 2>&1 &
APP_PID=$!

cleanup() {
  if kill -0 "$APP_PID" 2>/dev/null; then
    kill "$APP_PID" 2>/dev/null || true
    wait "$APP_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

echo "Waiting for the notary service to come up..."
READY=0
for _ in $(seq 1 60); do
  if curl -s -o /dev/null "$BASE_URL/api/notary/public-key"; then
    READY=1
    break
  fi
  sleep 1
done
if [ "$READY" -ne 1 ]; then
  echo "ERROR: the notary service did not come up within 60s. See $APP_LOG" >&2
  exit 1
fi
echo "Notary service is up."
echo

curl -s "$BASE_URL/api/notary/public-key" -o "$OUTPUT_DIR/notary-public-key.pem"
echo "Notary public key saved to $OUTPUT_DIR/notary-public-key.pem"
echo

echo "Registering one mandate: per-transaction max 100.00 USD, per-day max 250.00 USD, currency USD, denies 'blocked-vendor'..."
MANDATE_REQUEST=$(jq -n '{
  principalId: "acme-corp",
  agentId: "agent-007",
  validFrom: "2026-01-01T00:00:00Z",
  validUntil: "2027-01-01T00:00:00Z",
  perTransactionMaxMinor: 10000,
  perDayMaxMinor: 25000,
  allowedCurrencies: ["USD"],
  counterpartyAllowList: [],
  counterpartyDenyList: ["blocked-vendor"],
  approvalRequiredThresholdMinor: null,
  openingBalanceMinor: 100000
}')
MANDATE_RESPONSE=$(auth_header | curl -s -X POST "$BASE_URL/api/mandates" -H @- -H "Content-Type: application/json" -d "$MANDATE_REQUEST")
echo "$MANDATE_RESPONSE" > "$OUTPUT_DIR/mandate.json"
MANDATE_ID=$(echo "$MANDATE_RESPONSE" | jq -r '.mandateId')
MANDATE_VERSION=$(echo "$MANDATE_RESPONSE" | jq -r '.version')
echo "Mandate registered: $MANDATE_ID v$MANDATE_VERSION"
echo

submit_action() {
  local label="$1" counterparty="$2" amount_minor="$3"
  local request response acta_id
  request=$(jq -n --arg mandateId "$MANDATE_ID" --argjson mandateVersion "$MANDATE_VERSION" \
    --arg counterpartyId "$counterparty" --argjson amountMinor "$amount_minor" '{
      mandateId: $mandateId,
      mandateVersion: $mandateVersion,
      actionType: "pay",
      counterpartyId: $counterpartyId,
      amountMinor: $amountMinor,
      currency: "USD",
      railReference: "rail-ref-demo",
      agentIntentHash: "intent-hash-demo"
    }')
  response=$(auth_header | curl -s -X POST "$BASE_URL/api/actions" -H @- -H "Content-Type: application/json" -d "$request")
  echo "$response" > "$OUTPUT_DIR/$label.json"
  acta_id=$(echo "$response" | jq -r '.actaId')
  # NOTE: this progress line goes to STDERR on purpose -- this function's STDOUT is captured by the
  # caller via $(...) to get the file path; anything printed to stdout here would corrupt that capture.
  echo "  $label -> acta $acta_id, allPass=$(echo "$response" | jq '[.verdicts[].pass] | all')" >&2
  echo "$OUTPUT_DIR/$label.json"
}

echo "Submitting three actions (the third exceeds the 100.00 USD per-transaction limit)..."
ACTA1_FILE=$(submit_action "acta1" "vendor-a" 4000)
ACTA2_FILE=$(submit_action "acta2" "vendor-b" 4000)
ACTA3_FILE=$(submit_action "acta3" "vendor-c" 15000)
echo

echo "===== The three actas ====="
for f in "$ACTA1_FILE" "$ACTA2_FILE" "$ACTA3_FILE"; do
  echo "--- $f ---"
  cat "$f"
  echo
done

echo "===== Offline verifier CLI (java -jar acta-verify.jar <acta.json> <notary-public-key.pem>) ====="
RESULTS=()
for f in "$ACTA1_FILE" "$ACTA2_FILE" "$ACTA3_FILE"; do
  echo
  echo "--- verifying $f ---"
  set +e
  "$JAVA_BIN" -jar "$CLI_JAR" "$f" "$OUTPUT_DIR/notary-public-key.pem"
  CODE=$?
  set -e
  if [ "$CODE" -eq 0 ]; then
    RESULTS+=("PASS")
  else
    RESULTS+=("FAIL")
  fi
done

echo
echo "===== Full-chain, pair-aware verification (CC-6 fix, 2026-09-15 adversarial review) ====="
echo "acta2's declared previousHash is checked against acta1's ACTUAL hash (not just against itself):"
"$JAVA_BIN" -jar "$CLI_JAR" "$ACTA2_FILE" "$OUTPUT_DIR/notary-public-key.pem" "$ACTA1_FILE" || true
echo

echo "===== Demo summary ====="
echo "acta1 (vendor-a, 40.00 USD):  ${RESULTS[0]}"
echo "acta2 (vendor-b, 40.00 USD):  ${RESULTS[1]}"
echo "acta3 (vendor-c, 150.00 USD): ${RESULTS[2]} (expected: FAIL, rule MANDATE_RESPECTED / PER_TRANSACTION_MAX_EXCEEDED)"

if [ "${RESULTS[0]}" = "PASS" ] && [ "${RESULTS[1]}" = "PASS" ] && [ "${RESULTS[2]}" = "FAIL" ]; then
  echo
  echo "DEMO OK: PASS, PASS, FAIL as expected."
  exit 0
else
  echo
  echo "DEMO MISMATCH: expected PASS, PASS, FAIL." >&2
  exit 1
fi
