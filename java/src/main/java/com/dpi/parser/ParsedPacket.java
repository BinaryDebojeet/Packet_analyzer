package com.dpi.parser;

/**
 * Human-readable parsed view of a packet. Ported from the C++
 * {@code struct ParsedPacket}. Rather than a raw payload pointer, the payload is
 * referenced by {@code (data, payloadOffset, payloadLength)} into the original
 * packet bytes.
 */
public class ParsedPacket {
    // Timestamps
    public long timestampSec;
    public long timestampUsec;

    // Ethernet layer
    public String srcMac;
    public String destMac;
    public int etherType;

    // IP layer (if present)
    public boolean hasIp = false;
    public int ipVersion;
    public String srcIp;
    public String destIp;
    public int protocol;   // TCP=6, UDP=17, ICMP=1
    public int ttl;

    // Transport layer (if present)
    public boolean hasTcp = false;
    public boolean hasUdp = false;
    public int srcPort;
    public int destPort;

    // TCP-specific
    public int tcpFlags;
    public long seqNumber;
    public long ackNumber;

    // Payload, referenced into the original packet byte array
    public byte[] data;
    public int payloadOffset;
    public int payloadLength;
}
