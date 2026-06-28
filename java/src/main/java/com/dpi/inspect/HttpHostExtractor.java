package com.dpi.inspect;

import java.nio.charset.StandardCharsets;
import java.util.Optional;

/**
 * Extracts the {@code Host} header from an unencrypted HTTP request. Faithful
 * port of the C++ {@code HTTPHostExtractor}.
 */
public final class HttpHostExtractor {
    private HttpHostExtractor() {
    }

    private static final String[] METHODS = {"GET ", "POST", "PUT ", "HEAD", "DELE", "PATC", "OPTI"};

    public static boolean isHttpRequest(byte[] buf, int off, int len) {
        if (len < 4) {
            return false;
        }
        for (String method : METHODS) {
            if (matches(buf, off, method)) {
                return true;
            }
        }
        return false;
    }

    private static boolean matches(byte[] buf, int off, String prefix) {
        for (int i = 0; i < prefix.length(); i++) {
            if ((buf[off + i] & 0xFF) != prefix.charAt(i)) {
                return false;
            }
        }
        return true;
    }

    public static Optional<String> extract(byte[] buf, int off, int len) {
        if (!isHttpRequest(buf, off, len)) {
            return Optional.empty();
        }

        // Case-insensitive search for a "Host:" header line.
        for (int i = 0; i + 6 < len; i++) {
            int p = off + i;
            if ((buf[p] == 'H' || buf[p] == 'h')
                    && (buf[p + 1] == 'o' || buf[p + 1] == 'O')
                    && (buf[p + 2] == 's' || buf[p + 2] == 'S')
                    && (buf[p + 3] == 't' || buf[p + 3] == 'T')
                    && buf[p + 4] == ':') {

                int start = i + 5;
                while (start < len && (buf[off + start] == ' ' || buf[off + start] == '\t')) {
                    start++;
                }
                int end = start;
                while (end < len && buf[off + end] != '\r' && buf[off + end] != '\n') {
                    end++;
                }
                if (end > start) {
                    String host = new String(buf, off + start, end - start, StandardCharsets.US_ASCII);
                    int colon = host.indexOf(':');
                    if (colon >= 0) {
                        host = host.substring(0, colon);  // strip port
                    }
                    return Optional.of(host);
                }
            }
        }
        return Optional.empty();
    }
}
