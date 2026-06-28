package com.dpi.inspect;

import java.nio.charset.StandardCharsets;
import java.util.Optional;

/**
 * Extracts the Server Name Indication (SNI) from a TLS Client Hello. Faithful
 * port of the C++ {@code SNIExtractor}.
 *
 * <p>All offsets are relative to {@code off} within {@code buf}; {@code len} is
 * the usable payload length starting at {@code off}. This replaces the C++
 * {@code (const uint8_t* payload, size_t length)} pointer/length pair.
 */
public final class SniExtractor {
    private SniExtractor() {
    }

    private static final int CONTENT_TYPE_HANDSHAKE = 0x16;
    private static final int HANDSHAKE_CLIENT_HELLO = 0x01;
    private static final int EXTENSION_SNI = 0x0000;
    private static final int SNI_TYPE_HOSTNAME = 0x00;

    static int readUint16BE(byte[] buf, int pos) {
        return ((buf[pos] & 0xFF) << 8) | (buf[pos + 1] & 0xFF);
    }

    static int readUint24BE(byte[] buf, int pos) {
        return ((buf[pos] & 0xFF) << 16) | ((buf[pos + 1] & 0xFF) << 8) | (buf[pos + 2] & 0xFF);
    }

    public static boolean isTlsClientHello(byte[] buf, int off, int len) {
        if (len < 9) {
            return false;
        }
        if ((buf[off] & 0xFF) != CONTENT_TYPE_HANDSHAKE) {
            return false;
        }
        int version = readUint16BE(buf, off + 1);
        if (version < 0x0300 || version > 0x0304) {
            return false;
        }
        int recordLength = readUint16BE(buf, off + 3);
        if (recordLength > len - 5) {
            return false;
        }
        return (buf[off + 5] & 0xFF) == HANDSHAKE_CLIENT_HELLO;
    }

    /** Extract the SNI hostname, or empty if this is not a Client Hello with SNI. */
    public static Optional<String> extract(byte[] buf, int off, int len) {
        if (!isTlsClientHello(buf, off, len)) {
            return Optional.empty();
        }

        // offset tracked relative to off; compared against len
        int offset = 5;            // skip TLS record header (5 bytes)
        // handshake header: type (1) already checked, length (3)
        offset += 4;
        offset += 2;               // client version
        offset += 32;              // random

        // Session ID
        if (offset >= len) return Optional.empty();
        int sessionIdLength = buf[off + offset] & 0xFF;
        offset += 1 + sessionIdLength;

        // Cipher suites
        if (offset + 2 > len) return Optional.empty();
        int cipherSuitesLength = readUint16BE(buf, off + offset);
        offset += 2 + cipherSuitesLength;

        // Compression methods
        if (offset >= len) return Optional.empty();
        int compressionMethodsLength = buf[off + offset] & 0xFF;
        offset += 1 + compressionMethodsLength;

        // Extensions
        if (offset + 2 > len) return Optional.empty();
        int extensionsLength = readUint16BE(buf, off + offset);
        offset += 2;

        int extensionsEnd = offset + extensionsLength;
        if (extensionsEnd > len) {
            extensionsEnd = len;  // truncated, parse what we can
        }

        while (offset + 4 <= extensionsEnd) {
            int extensionType = readUint16BE(buf, off + offset);
            int extensionLength = readUint16BE(buf, off + offset + 2);
            offset += 4;

            if (offset + extensionLength > extensionsEnd) {
                break;
            }

            if (extensionType == EXTENSION_SNI) {
                if (extensionLength < 5) break;
                int sniListLength = readUint16BE(buf, off + offset);
                if (sniListLength < 3) break;
                int sniType = buf[off + offset + 2] & 0xFF;
                int sniLength = readUint16BE(buf, off + offset + 3);
                if (sniType != SNI_TYPE_HOSTNAME) break;
                if (sniLength > extensionLength - 5) break;
                return Optional.of(new String(buf, off + offset + 5, sniLength, StandardCharsets.US_ASCII));
            }

            offset += extensionLength;
        }

        return Optional.empty();
    }
}
