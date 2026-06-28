package com.dpi.parser;

/**
 * Protocol-layer constants. Consolidates the C++ {@code namespace TCPFlags},
 * {@code namespace Protocol}, and {@code namespace EtherType} from
 * {@code packet_parser.h}.
 */
public final class ProtocolConstants {
    private ProtocolConstants() {
    }

    // TCP flags
    public static final int FIN = 0x01;
    public static final int SYN = 0x02;
    public static final int RST = 0x04;
    public static final int PSH = 0x08;
    public static final int ACK = 0x10;
    public static final int URG = 0x20;

    // IP protocol numbers
    public static final int PROTO_ICMP = 1;
    public static final int PROTO_TCP = 6;
    public static final int PROTO_UDP = 17;

    // EtherType values
    public static final int ETHERTYPE_IPV4 = 0x0800;
    public static final int ETHERTYPE_IPV6 = 0x86DD;
    public static final int ETHERTYPE_ARP = 0x0806;
}
