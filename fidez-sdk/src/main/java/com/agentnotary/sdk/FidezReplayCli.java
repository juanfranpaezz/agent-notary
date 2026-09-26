package com.agentnotary.sdk;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * The pilot week-1 replay harness: take the event export a partner already has, send it to a running
 * notary, and write out the acta for each event.
 *
 * <p>Why a replay harness and not an SDK the partner installs: the pilot design is explicit that the
 * partner sends us the events they already have and integrates NOTHING on their side. We map their
 * export and run it. This is the program that runs it.
 *
 * <pre>
 *   java -cp ... com.agentnotary.sdk.FidezReplayCli &lt;baseUrl&gt; &lt;events.jsonl&gt; &lt;outDir&gt; [acta-verify.jar]
 * </pre>
 *
 * <p>The events file is JSON Lines. Each line is {@code {"kind": "mandate"|"action", "body": { ... }}}.
 * A {@code mandate} line registers a mandate and becomes the CURRENT mandate. An {@code action} line
 * whose body omits {@code mandateId}/{@code mandateVersion} inherits them from the current mandate,
 * which is what a real partner export looks like - it has payments, not our mandate ids. Blank lines
 * and lines starting with {@code #} are skipped.
 *
 * <p>If the optional {@code acta-verify.jar} path is given, every acta written is then handed to the
 * EXISTING offline verifier as a separate process, exactly as a partner would run it on their own
 * machine. This client never verifies a signature itself.
 *
 * <p>A transport failure on an ACTION line (no HTTP answer: {@code FidezTransportFailureException}) is
 * a line failure and the replay goes on with the next line, as a refusal and an unknown status already
 * did. Any other exception still ends the run: a failure on a mandate line or on the public-key fetch,
 * and on an action line a schema violation or an unreadable 201 body.
 *
 * <p>Exit code 0 only if every line was processed and, when verification was requested, every acta
 * that all-passed verified. Refusals and FAILING actas are reported, not swallowed - a FAILING acta
 * is a valid receipt of an action that broke a rule, and the whole product is that you get one.
 */
public final class FidezReplayCli {

    private FidezReplayCli() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 3 || args.length > 4) {
            System.err.println("usage: FidezReplayCli <baseUrl> <events.jsonl> <outDir> [acta-verify.jar]");
            System.exit(2);
            return;
        }
        int exit = run(URI.create(args[0]), Path.of(args[1]), Path.of(args[2]),
                args.length == 4 ? Path.of(args[3]) : null);
        System.exit(exit);
    }

    /** The whole replay, returning the process exit code. Separated from {@code main} so a test can call it. */
    public static int run(URI baseUri, Path eventsJsonl, Path outDir, Path actaVerifyJarOrNull)
            throws IOException, InterruptedException {
        return run(new FidezClient(baseUri), eventsJsonl, outDir, actaVerifyJarOrNull);
    }

    /** Package-private on purpose: the same replay with a client a test built (a synthetic key, a short
     *  deadline); callers get the public entry point above. */
    static int run(FidezClient client, Path eventsJsonl, Path outDir, Path actaVerifyJarOrNull)
            throws IOException, InterruptedException {
        Files.createDirectories(outDir);

        Path pem = outDir.resolve("notary-public-key.pem");
        Files.writeString(pem, client.notaryPublicKeyPem(), StandardCharsets.UTF_8);
        System.out.println("notary public key -> " + pem);

        String currentMandateId = null;
        int currentMandateVersion = -1;
        List<Path> writtenActas = new ArrayList<>();
        int failures = 0;
        int lineNumber = 0;
        int actaNumber = 0;

        for (String line : Files.readAllLines(eventsJsonl, StandardCharsets.UTF_8)) {
            lineNumber++;
            String trimmed = line.trim();
            if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                continue;
            }
            JsonNode entry = FidezSchemas.parse(trimmed);
            String kind = entry.path("kind").asText("");
            JsonNode body = entry.get("body");
            if (body == null || !body.isObject()) {
                System.err.println("line " + lineNumber + ": no object 'body'");
                failures++;
                continue;
            }

            if ("mandate".equals(kind)) {
                JsonNode mandate = client.registerMandate(body);
                currentMandateId = mandate.get("mandateId").asText();
                currentMandateVersion = mandate.get("version").asInt();
                Files.writeString(outDir.resolve("mandate.json"), pretty(mandate), StandardCharsets.UTF_8);
                System.out.println("line " + lineNumber + ": mandate " + currentMandateId
                        + " v" + currentMandateVersion);
            } else if ("action".equals(kind)) {
                ObjectNode action = (ObjectNode) body.deepCopy();
                if (!action.has("mandateId")) {
                    if (currentMandateId == null) {
                        System.err.println("line " + lineNumber + ": action before any mandate line");
                        failures++;
                        continue;
                    }
                    action.put("mandateId", currentMandateId);
                    action.put("mandateVersion", currentMandateVersion);
                }
                // A human approval names the action it was issued for, mandate id included, and the
                // notary compares the two (APPROVAL_MISMATCH). A partner export has no mandate ids
                // anywhere, so fill them here too rather than making the mapper invent them.
                if (action.get("humanApproval") != null && action.get("humanApproval").isObject()) {
                    ObjectNode approval = (ObjectNode) action.get("humanApproval");
                    if (!approval.has("mandateId")) {
                        approval.put("mandateId", action.get("mandateId").asText());
                        approval.put("mandateVersion", action.get("mandateVersion").asInt());
                    }
                }
                actaNumber++;
                try {
                    JsonNode acta = client.submitAction(action);
                    Path out = outDir.resolve("acta" + actaNumber + ".json");
                    Files.writeString(out, pretty(acta), StandardCharsets.UTF_8);
                    writtenActas.add(out);
                    boolean allPass = true;
                    List<String> failingRules = new ArrayList<>();
                    for (JsonNode v : acta.get("verdicts")) {
                        if (!v.get("pass").asBoolean()) {
                            allPass = false;
                            failingRules.add(v.get("rule").asText() + "/" + v.get("code").asText());
                        }
                    }
                    System.out.println("line " + lineNumber + ": acta " + acta.get("actaId").asText()
                            + " chainSeq=" + acta.get("chainSeq").asInt()
                            + " allPass=" + allPass + (allPass ? "" : " failing=" + failingRules)
                            + " -> " + out);
                } catch (FidezClient.FidezRefusedException e) {
                    System.out.println("line " + lineNumber + ": REFUSED " + e.code() + " (no acta): "
                            + e.getMessage());
                } catch (FidezClient.FidezOutcomeUnknownException e) {
                    // NOT the same event as a refusal and it must not be printed as one: the notary may
                    // have witnessed this action before the answer went wrong. Re-running the file blindly
                    // after this line is how a replay turns one payment into two, so it counts as a line
                    // failure and the run exits non-zero.
                    System.out.println("line " + lineNumber + ": OUTCOME UNKNOWN (HTTP " + e.httpStatus()
                            + ") - this action MAY OR MAY NOT have been witnessed. Resolve it before "
                            + "re-running this line: " + e.getMessage());
                    failures++;
                } catch (FidezClient.FidezTransportFailureException e) {
                    // NO HTTP answer at all. It used to escape uncaught and abort the whole replay: every later
                    // line unsent, and this one never reported as what it is. After TIMEOUT or IO the notary
                    // may have witnessed the action before the connection went wrong - the same unknown as
                    // above - so it is a line failure and the run goes on. UNREACHABLE is the one reason
                    // where no connection was made, and the line says so instead of claiming an unknown.
                    boolean noConnection = e.reason() == FidezClient.TransportFailureReason.UNREACHABLE;
                    System.out.println("line " + lineNumber + ": NO HTTP ANSWER (" + e.reason() + ") - "
                            + (noConnection
                                    ? "no connection was established, so this action was not witnessed: "
                                    : "OUTCOME UNKNOWN: this action MAY OR MAY NOT have been witnessed. Resolve "
                                            + "it before re-running this line: ")
                            + e.getMessage());
                    failures++;
                }
            } else {
                System.err.println("line " + lineNumber + ": unknown kind '" + kind + "'");
                failures++;
            }
        }

        if (actaVerifyJarOrNull != null) {
            System.out.println();
            System.out.println("=== offline verification, one separate process per acta ===");
            for (Path acta : writtenActas) {
                int code = verifyOffline(actaVerifyJarOrNull, acta, pem);
                System.out.println((code == 0 ? "PASS" : "FAIL(" + code + ")") + "  " + acta);
            }
        }

        System.out.println();
        System.out.println("replayed " + actaNumber + " action(s), wrote " + writtenActas.size()
                + " acta(s), " + failures + " line failure(s)");
        return failures == 0 ? 0 : 1;
    }

    /**
     * Runs the EXISTING {@code acta-verify.jar} in a separate process. Deliberately not an in-process
     * call: the point of the offline verifier is that a partner runs it themselves against a jar and a
     * public key, with nothing of ours in the loop.
     */
    private static int verifyOffline(Path actaVerifyJar, Path acta, Path pem)
            throws IOException, InterruptedException {
        String javaHome = System.getProperty("java.home");
        Path javaBin = Path.of(javaHome, "bin", "java");
        ProcessBuilder pb = new ProcessBuilder(javaBin.toString(), "-jar", actaVerifyJar.toString(),
                acta.toString(), pem.toString());
        pb.redirectErrorStream(true);
        Process p = pb.start();
        String output = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        int code = p.waitFor();
        for (String l : output.split("\\R")) {
            System.out.println("    | " + l);
        }
        return code;
    }

    private static String pretty(JsonNode node) throws IOException {
        return FidezSchemas.mapper().writerWithDefaultPrettyPrinter().writeValueAsString(node);
    }
}
