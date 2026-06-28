package com.dpi.parser;

import com.dpi.pcap.RawPacket;

/**
 * Parses raw Ethernet/IPv4/TCP/UDP packet bytes into a {@link ParsedPacket}.
 * Faithful port of the C++ {@code PacketParser}. All multi-byte protocol fields
 * are big-endian (network order); the {@code u16}/{@code u32} helpers replace the
 * C++ {@code ntohs}/{@code ntohl} calls.
 */
public final class PacketParser {
    private PacketParser() {
    }

    /** Parse a raw packet. Returns false if the packet is too short/malformed. */
    public static boolean parse(RawPacket raw, ParsedPacket parsed) {
        parsed.timestampSec = raw.header.tsSec;
        parsed.timestampUsec = raw.header.tsUsec;
        parsed.hasIp = false;
        parsed.hasTcp = false;
        parsed.hasUdp = false;
        parsed.data = raw.data;

        byte[] data = raw.data;
        int len = data.length;
        int[] offset = {0};

        if (!parseEthernet(data, len, parsed, offset)) {
            return false;
        }

        if (parsed.etherType == ProtocolConstants.ETHERTYPE_IPV4) {
            if (!parseIPv4(data, len, parsed, offset)) {
                return false;
            }
            if (parsed.protocol == ProtocolConstants.PROTO_TCP) {
                if (!parseTcp(data, len, parsed, offset)) {
                    return false;
                }
            } else if (parsed.protocol == ProtocolConstants.PROTO_UDP) {
                if (!parseUdp(data, len, parsed, offset)) {
                    return false;
                }
            }
        }

        if (offset[0] < len) {
            parsed.payloadOffset = offset[0];
            parsed.payloadLength = len - offset[0];
        } else {
            parsed.payloadOffset = len;
            parsed.payloadLength = 0;
        }
        return true;
    }

    private static boolean parseEthernet(byte[] data, int len, ParsedPacket parsed, int[] offset) {
        final int ETH_HEADER_LEN = 14;
        if (len < ETH_HEADER_LEN) {
            return false;
        }
        parsed.destMac = macToString(data, 0);
        parsed.srcMac = macToString(data, 6);
        parsed.etherType = u16(data, 12);
        offset[0] = ETH_HEADER_LEN;
        return true;
    }

    private static boolean parseIPv4(byte[] data, int len, ParsedPacket parsed, int[] offset) {
        final int MIN_IP_HEADER_LEN = 20;
        int base = offset[0];
        if (len < base + MIN_IP_HEADER_LEN) {
            return false;
        }

        int versionIhl = data[base] & 0xFF;
        parsed.ipVersion = (versionIhl >> 4) & 0x0F;
        int ihl = versionIhl & 0x0F;  // header length in 32-bit words

        if (parsed.ipVersion != 4) {
            return false;
        }

        int ipHeaderLen = ihl * 4;
        if (ipHeaderLen < MIN_IP_HEADER_LEN || len < base + ipHeaderLen) {
            return false;
        }

        parsed.ttl = data[base + 8] & 0xFF;
        parsed.protocol = data[base + 9] & 0xFF;
        parsed.srcIp = ipToString(data, base + 12);
        parsed.destIp = ipToString(data, base + 16);
        parsed.hasIp = true;
        offset[0] = base + ipHeaderLen;
        return true;
    }

    private static boolean parseTcp(byte[] data, int len, ParsedPacket parsed, int[] offset) {
        final int MIN_TCP_HEADER_LEN = 20;
        int base = offset[0];
        if (len < base + MIN_TCP_HEADER_LEN) {
            return false;
        }

        parsed.srcPort = u16(data, base);
        parsed.destPort = u16(data, base + 2);
        parsed.seqNumber = u32(data, base + 4);
        parsed.ackNumber = u32(data, base + 8);

        int dataOffset = (data[base + 12] >> 4) & 0x0F;  // header length in 32-bit words
        int tcpHeaderLen = dataOffset * 4;
        parsed.tcpFlags = data[base + 13] & 0xFF;

        if (tcpHeaderLen < MIN_TCP_HEADER_LEN || len < base + tcpHeaderLen) {
            return false;
        }
        parsed.hasTcp = true;
        offset[0] = base + tcpHeaderLen;
        return true;
    }

    private static boolean parseUdp(byte[] data, int len, ParsedPacket parsed, int[] offset) {
        final int UDP_HEADER_LEN = 8;
        int base = offset[0];
        if (len < base + UDP_HEADER_LEN) {
            return false;
        }
        parsed.srcPort = u16(data, base);
        parsed.destPort = u16(data, base + 2);
        parsed.hasUdp = true;
        offset[0] = base + UDP_HEADER_LEN;
        return true;
    }

    // ---- helpers ----

    /** Read a big-endian unsigned 16-bit value (replaces C++ ntohs). */
    private static int u16(byte[] data, int off) {
        return ((data[off] & 0xFF) << 8) | (data[off + 1] & 0xFF);
    }

    /** Read a big-endian unsigned 32-bit value (replaces C++ ntohl). */
    private static long u32(byte[] data, int off) {
        return ((long) (data[off] & 0xFF) << 24)
                | ((data[off + 1] & 0xFF) << 16)
                | ((data[off + 2] & 0xFF) << 8)
                | (data[off + 3] & 0xFF);
    }

    public static String macToString(byte[] mac, int off) {
        StringBuilder sb = new StringBuilder(17);
        for (int i = 0; i < 6; i++) {
            if (i > 0) {
                sb.append(':');
            }
            sb.append(String.format("%02x", mac[off + i] & 0xFF));
        }
        return sb.toString();
    }

    /**
     * Format 4 IP bytes as dotted decimal. Mirrors the C++ path of memcpy into a
     * little-endian {@code uint32} then printing {@code (ip>>0)&0xFF . ...}: with
     * the four network bytes b0..b3, this yields "b0.b1.b2.b3".
     */
    public static String ipToString(byte[] data, int off) {
        return (data[off] & 0xFF) + "."
                + (data[off + 1] & 0xFF) + "."
                + (data[off + 2] & 0xFF) + "."
                + (data[off + 3] & 0xFF);
    }

    public static String protocolToString(int protocol) {
        switch (protocol) {
            case ProtocolConstants.PROTO_ICMP:
                return "ICMP";
            case ProtocolConstants.PROTO_TCP:
                return "TCP";
            case ProtocolConstants.PROTO_UDP:
                return "UDP";
            default:
                return "Unknown(" + protocol + ")";
        }
    }

    public static String tcpFlagsToString(int flags) {
        StringBuilder sb = new StringBuilder();
        if ((flags & ProtocolConstants.SYN) != 0) sb.append("SYN ");
        if ((flags & ProtocolConstants.ACK) != 0) sb.append("ACK ");
        if ((flags & ProtocolConstants.FIN) != 0) sb.append("FIN ");
        if ((flags & ProtocolConstants.RST) != 0) sb.append("RST ");
        if ((flags & ProtocolConstants.PSH) != 0) sb.append("PSH ");
        if ((flags & ProtocolConstants.URG) != 0) sb.append("URG ");
        if (sb.length() > 0) {
            sb.setLength(sb.length() - 1);  // drop trailing space
        }
        return sb.length() == 0 ? "none" : sb.toString();
    }
}
