package com.dpi.pcap;

/** A single captured packet: its record header plus the raw bytes. Ported from C++ {@code struct RawPacket}. */
public class RawPacket {
    public final PcapPacketHeader header = new PcapPacketHeader();
    public byte[] data;  // the actual packet bytes
}
