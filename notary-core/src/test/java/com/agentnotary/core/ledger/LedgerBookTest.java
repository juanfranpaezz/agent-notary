package com.agentnotary.core.ledger;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.time.Instant;
import org.junit.jupiter.api.Test;

class LedgerBookTest {

    @Test
    void post_recordsDoubleEntryWithPreAndPostBalances() {
        LedgerBook book = new LedgerBook();
        book.openIfAbsent("principal:acme:USD", 100_000L);
        book.openIfAbsent("counterparty:vendor-a:USD", 0L);

        LedgerEffect effect = book.post("principal:acme:USD", "counterparty:vendor-a:USD", 4_000L, "USD", Instant.now());

        assertEquals(100_000L, effect.debitPreBalanceMinor());
        assertEquals(96_000L, effect.debitPostBalanceMinor());
        assertEquals(0L, effect.creditPreBalanceMinor());
        assertEquals(4_000L, effect.creditPostBalanceMinor());
        assertEquals(96_000L, book.balanceOf("principal:acme:USD"));
        assertEquals(4_000L, book.balanceOf("counterparty:vendor-a:USD"));
        assertEquals(1, book.allPostings().size());
    }

    @Test
    void post_twiceAccumulatesBalanceCorrectly() {
        LedgerBook book = new LedgerBook();
        book.openIfAbsent("principal:acme:USD", 100_000L);

        book.post("principal:acme:USD", "counterparty:vendor-a:USD", 4_000L, "USD", Instant.now());
        LedgerEffect second = book.post("principal:acme:USD", "counterparty:vendor-b:USD", 4_000L, "USD", Instant.now());

        assertEquals(92_000L, second.debitPostBalanceMinor());
        assertEquals(2, book.allPostings().size());
    }

    @Test
    void post_amountExceedingBalance_stillPosts_witnessModeDoesNotBlock() {
        // Witness mode: the ledger records what the rail is REPORTED to have done, regardless of the
        // verdict. The overdraft is caught by InvariantVerifier.noOverdraft(), not by LedgerBook itself.
        LedgerBook book = new LedgerBook();
        book.openIfAbsent("principal:acme:USD", 1_000L);

        LedgerEffect effect = book.post("principal:acme:USD", "counterparty:vendor-a:USD", 5_000L, "USD", Instant.now());

        assertEquals(-4_000L, effect.debitPostBalanceMinor());
    }

    @Test
    void openIfAbsent_isIdempotent() {
        LedgerBook book = new LedgerBook();
        book.openIfAbsent("principal:acme:USD", 100_000L);
        book.openIfAbsent("principal:acme:USD", 999_999L);
        assertEquals(100_000L, book.balanceOf("principal:acme:USD"));
    }
}
