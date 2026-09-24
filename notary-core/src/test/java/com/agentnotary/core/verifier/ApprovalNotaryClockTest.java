package com.agentnotary.core.verifier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.agentnotary.core.TestFixtures;
import com.agentnotary.core.model.ActionEventCore;
import com.agentnotary.core.model.HumanApproval;
import com.agentnotary.core.model.MandateSnapshot;
import java.time.Instant;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * PERMANENT REGRESSION TEST for open item O4 / attack N4: <b>an approval dated in the FUTURE of the
 * notary's own clock was accepted.</b>
 *
 * <p>Measured at {@code 464889a}: {@code approvedAt = receivedAt + 1 h} on an action with
 * {@code occurredAt = receivedAt + 2 h} - both inside the 24 h skew window - gave {@code allPass=true},
 * because {@code APPROVAL_AFTER_ACTION} compared {@code approvedAt} only against the CLIENT-supplied
 * {@code occurredAt}. A client that controls {@code occurredAt} controls that whole check: it can always
 * move the action later than the approval. The notary's own {@code receivedAt} is the one instant the
 * client cannot move, and an approval dated after it had, at the moment the notary witnessed the action,
 * not happened yet.
 */
class ApprovalNotaryClockTest {

    private static final Instant RECEIVED_AT = Instant.parse("2026-09-15T12:00:00Z");

    private static MandateSnapshot approvalMandate() {
        return TestFixtures.mandate(10_000_000L, 100_000_000L, Set.of("USD"), Set.of(), Set.of(), 1_000L,
                TestFixtures.MANDATE_FROM, TestFixtures.MANDATE_UNTIL);
    }

    private static HumanApproval approvalAt(Instant approvedAt) {
        return com.agentnotary.core.TestFixtures.signedApproval("apr-1", "cfo-jane", approvedAt, null, "mandate-test", 1, "vendor-a",
                50_000L, "USD");
    }

    private static ActionEventCore actionAt(Instant occurredAt) {
        return new ActionEventCore("pay", "vendor-a", 50_000L, "USD", "rail-ref", "intent-hash", occurredAt);
    }

    /** THE ATTACK. Both the approval and the action are stamped in the notary's future. */
    @Test
    void approvalDatedAfterTheNotaryReceivedTheAction_fails_N4() {
        Verdict v = InvariantVerifier.approvalPresentWhenRequired(approvalMandate(),
                actionAt(RECEIVED_AT.plusSeconds(7200)), approvalAt(RECEIVED_AT.plusSeconds(3600)), true,
                RECEIVED_AT);

        assertFalse(v.pass(), "an approval dated in the future of the notary clock must not pass: " + v.detail());
        assertEquals("APPROVAL_AFTER_RECEIPT", v.code());
        assertTrue(v.detail().contains("cannot be dated in the future of the notary clock"), v.detail());
    }

    /** Even ONE second past the notary's reading is refused - the edge is exclusive on the right side. */
    @Test
    void approvalOneSecondAfterReceipt_fails() {
        Verdict v = InvariantVerifier.approvalPresentWhenRequired(approvalMandate(),
                actionAt(RECEIVED_AT.plusSeconds(10)), approvalAt(RECEIVED_AT.plusSeconds(1)), true, RECEIVED_AT);
        assertFalse(v.pass(), v.detail());
        assertEquals("APPROVAL_AFTER_RECEIPT", v.code());
    }

    /** THE DOES-NOT-FIRE SIDE. An honest approval - given before the action, before the notary saw it -
     *  still passes, and the check is not a blanket refusal of approvals. */
    @Test
    void anApprovalGivenBeforeTheActionAndBeforeReceipt_passes() {
        Verdict v = InvariantVerifier.approvalPresentWhenRequired(approvalMandate(),
                actionAt(RECEIVED_AT.minusSeconds(60)), approvalAt(RECEIVED_AT.minusSeconds(120)), true,
                RECEIVED_AT);
        assertTrue(v.pass(), v.detail());
        assertTrue(v.detail().contains("at or before the notary's receivedAt"), v.detail());
    }

    /** The exact receipt instant is inside the window (the check is "after", not "at or after"). */
    @Test
    void approvalExactlyAtTheReceiptInstant_passes() {
        Verdict v = InvariantVerifier.approvalPresentWhenRequired(approvalMandate(),
                actionAt(RECEIVED_AT), approvalAt(RECEIVED_AT), true, RECEIVED_AT);
        assertTrue(v.pass(), v.detail());
    }

    /**
     * A caller with NO receivedAt of its own must get a verdict that SAYS the notary-clock check was not
     * performed, rather than one that reads identical to a performed one. This is the same lesson as the
     * stored CHAIN_CONTINUITY marker (open item O8).
     */
    @Test
    void withoutAReceivedAt_theCheckIsSkipped_andTheVerdictSaysSo() {
        Verdict v = InvariantVerifier.approvalPresentWhenRequired(approvalMandate(),
                actionAt(RECEIVED_AT.plusSeconds(7200)), approvalAt(RECEIVED_AT.plusSeconds(3600)), true, null);

        assertTrue(v.pass(), "with no notary clock supplied, the old behaviour is preserved: " + v.detail());
        assertTrue(v.detail().contains("NOT anchored to a notary receivedAt"),
                "a skipped check must never read as a performed one: " + v.detail());
    }

    /** The pre-existing APPROVAL_AFTER_ACTION check is untouched and still fires on its own case. */
    @Test
    void approvalAfterTheActionItself_stillFails_withTheOriginalCode() {
        Verdict v = InvariantVerifier.approvalPresentWhenRequired(approvalMandate(),
                actionAt(RECEIVED_AT.minusSeconds(3600)), approvalAt(RECEIVED_AT.minusSeconds(60)), true,
                RECEIVED_AT);
        assertFalse(v.pass(), v.detail());
        assertEquals("APPROVAL_AFTER_ACTION", v.code());
    }
}
