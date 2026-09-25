package com.agentnotary.app;

import com.agentnotary.core.ledger.LedgerBook;
import com.agentnotary.core.mandate.MandateRegistry;
import java.time.Clock;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Wires the plain-Java {@code notary-core} components as Spring beans. Kept deliberately here, not in
 * {@code notary-core} itself: the domain core stays framework-free so it can be reused unchanged by
 * {@code acta-verify-cli}, which has no Spring dependency at all.
 */
@Configuration
public class CoreBeansConfig {

    @Bean
    public MandateRegistry mandateRegistry() {
        return new MandateRegistry();
    }

    @Bean
    public LedgerBook ledgerBook() {
        return new LedgerBook();
    }

    /** The notary clock ActaStore reads receive times from (four-controls Run 1, manifest D-C).
     *  Production: the system UTC clock, i.e. the behaviour before the clock was injectable. */
    @Bean
    public Clock notaryClock() {
        return Clock.systemUTC();
    }
}
