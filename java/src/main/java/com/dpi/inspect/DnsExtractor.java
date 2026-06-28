package com.dpi.inspect;

import java.nio.charset.StandardCharsets;
import java.util.Optional;

/**
 * Extracts the queried domain name from a DNS request. Faithful port of the C++
 * {@code DNSExtractor}.
 */
public final class DnsExtractor {
    private DnsExtractor() {
    }

    public static boolean isDnsQuery(byte[] buf, int off, int len) {
        if (len < 12) {
            return false;
        }
        int flags = buf[off + 2] & 0xFF;
        if ((flags & 0x80) != 0) {
            return false;  // response, not a query
        }
        int qdcount = ((buf[off + 4] & 0xFF) << 8) | (buf[off + 5] & 0xFF);
        return qdcount != 0;
    }

    public static Optional<String> extractQuery(byte[] buf, int off, int len) {
        if (!isDnsQuery(buf, off, len)) {
            return Optional.empty();
        }

        int offset = 12;  // DNS question section starts after the 12-byte header
        StringBuilder domain = new StringBuilder();

        while (offset < len) {
            int labelLength = buf[off + offset] & 0xFF;
            if (labelLength == 0) {
                break;  // end of name
            }
            if (labelLength > 63) {
                break;  // compression pointer or invalid
            }
            offset++;
            if (offset + labelLength > len) {
                break;
            }
            if (domain.length() > 0) {
                domain.append('.');
            }
            domain.append(new String(buf, off + offset, labelLength, StandardCharsets.US_ASCII));
            offset += labelLength;
        }

        return domain.length() == 0 ? Optional.empty() : Optional.of(domain.toString());
    }
}
