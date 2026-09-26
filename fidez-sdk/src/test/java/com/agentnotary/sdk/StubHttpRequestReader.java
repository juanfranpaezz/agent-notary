package com.agentnotary.sdk;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * Test helper for the raw-socket stub notaries: reads ONE whole HTTP/1.1 request - the head and, when it
 * announces one, its Content-Length body.
 *
 * <p>Why a stub must read all of it: a stub that answers after a single {@code read} and then closes can
 * close with request bytes still unread (a POST body often arrives in a second segment), and the OS then
 * answers the client with a connection RESET instead of the response - a transport failure the test did
 * not plant. Measured 2026-09-25: exactly that turned a schema-violation case into a TRANSPORT_IO one.
 */
final class StubHttpRequestReader {

    private StubHttpRequestReader() {
    }

    /** The request as text (head plus body), or {@code null} when the client closed before a full head. */
    static String readWholeRequest(InputStream in) throws IOException {
        ByteArrayOutputStream head = new ByteArrayOutputStream();
        int last4 = 0;
        int b;
        while ((b = in.read()) != -1) {
            head.write(b);
            last4 = (last4 << 8) | b;
            if (last4 == 0x0D0A0D0A) {
                break;
            }
        }
        if (b == -1) {
            return null;
        }
        String headText = head.toString(StandardCharsets.US_ASCII);
        int contentLength = 0;
        for (String line : headText.split("\r\n")) {
            if (line.toLowerCase(Locale.ROOT).startsWith("content-length:")) {
                contentLength = Integer.parseInt(line.substring("content-length:".length()).trim());
            }
        }
        byte[] body = in.readNBytes(contentLength);
        return headText + new String(body, StandardCharsets.UTF_8);
    }
}
