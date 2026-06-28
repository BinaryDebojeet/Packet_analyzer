package com.dpi.inspect;

import java.util.Optional;

/**
 * Simplified SNI extraction for QUIC/HTTP3 Initial packets. Faithful port of the
 * C++ {@code QUICSNIExtractor}: it does not fully parse QUIC framing, but scans
 * for an embedded TLS Client Hello and delegates to {@link SniExtractor}.
 */
public final class QuicSniExtractor {
    private QuicSniExtractor() {
    }

    public static boolean isQuicInitial(byte[] buf, int off, int len) {
        if (len < 5) {
            return false;
        }
        int firstByte = buf[off] & 0xFF;
        // Long header form bit must be set.
        return (firstByte & 0x80) != 0;
    }

    public static Optional<String> extract(byte[] buf, int off, int len) {
        if (!isQuicInitial(buf, off, len)) {
            return Optional.empty();
        }

        // Scan for a Client Hello handshake-type byte and try to extract from
        // five bytes before it (the TLS record header position).
        for (int i = 0; i + 50 < len; i++) {
            if ((buf[off + i] & 0xFF) == 0x01) {
                int start = i - 5;
                if (start >= 0) {
                    Optional<String> result = SniExtractor.extract(buf, off + start, len - start);
                    if (result.isPresent()) {
                        return result;
                    }
                }
            }
        }
        return Optional.empty();
    }
}
