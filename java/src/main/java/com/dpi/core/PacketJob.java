package com.dpi.core;

/**
 * Self-contained packet wrapper passed between threads through queues. Ported
 * from the C++ {@code struct PacketJob} / {@code Packet}. Holds its own copy of
 * the packet bytes (no dangling pointers across threads) plus precomputed layer
 * offsets.
 */
public class PacketJob {
    public int packetId;
    public FiveTuple tuple;
    public byte[] data;
    public int ethOffset = 0;
    public int ipOffset = 0;
    public int transportOffset = 0;
    public int payloadOffset = 0;
    public int payloadLength = 0;
    public int tcpFlags = 0;

    // Timestamps (from the PCAP packet header)
    public long tsSec;
    public long tsUsec;
}
