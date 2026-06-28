package com.dpi.pcap;

/**
 * Per-packet record header (16 bytes) preceding each packet's bytes. Ported from
 * the C++ {@code struct PcapPacketHeader}.
 */
public class PcapPacketHeader {
    public long tsSec;    // timestamp seconds
    public long tsUsec;   // timestamp microseconds
    public long inclLen;  // bytes saved in file
    public long origLen;  // original packet length
}
