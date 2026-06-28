package com.dpi.pcap;

/**
 * PCAP global header (24 bytes), present once at the start of every {@code .pcap}
 * file. Ported from the C++ {@code struct PcapGlobalHeader}. Fields are stored in
 * host order after any necessary byte swap by {@link PcapReader}.
 */
public class PcapGlobalHeader {
    public long magicNumber;   // 0xa1b2c3d4 (or swapped)
    public int versionMajor;   // usually 2
    public int versionMinor;   // usually 4
    public int thisZone;       // GMT offset (usually 0)
    public long sigFigs;       // timestamp accuracy (usually 0)
    public long snapLen;       // max captured packet length
    public long network;       // data-link type (1 = Ethernet)
}
