package com.dpi.core;

/**
 * Five-tuple uniquely identifying a connection/flow.
 *
 * <p>Ported from the C++ {@code struct FiveTuple} plus {@code FiveTupleHash} in
 * {@code types.h}. IP addresses are stored as 32-bit values in the same
 * byte ordering produced by the C++ {@code parseIP} helper (octet 0 in the
 * least-significant byte). Ports and protocol are held in {@code int} fields but
 * only use their low 16 / 8 bits.
 *
 * <p>{@link #hash64()} reproduces the exact C++ hash-combine so that load-balancer
 * and fast-path selection ({@code hash % n}) distribute flows identically.
 */
public final class FiveTuple {
    public final int srcIp;   // unsigned 32-bit, low byte = first octet
    public final int dstIp;
    public final int srcPort; // unsigned 16-bit
    public final int dstPort;
    public final int protocol; // unsigned 8-bit (TCP=6, UDP=17)

    public FiveTuple(int srcIp, int dstIp, int srcPort, int dstPort, int protocol) {
        this.srcIp = srcIp;
        this.dstIp = dstIp;
        this.srcPort = srcPort & 0xFFFF;
        this.dstPort = dstPort & 0xFFFF;
        this.protocol = protocol & 0xFF;
    }

    /** Reverse tuple (swap source/destination) for bidirectional matching. */
    public FiveTuple reverse() {
        return new FiveTuple(dstIp, srcIp, dstPort, srcPort, protocol);
    }

    /**
     * 64-bit hash reproducing the C++ {@code FiveTupleHash} combine. On libstdc++
     * {@code std::hash<integer>} is the identity, so each field is folded in as its
     * own value. Returned as a {@code long}; callers needing a bucket index should
     * use {@link Long#remainderUnsigned}.
     */
    public long hash64() {
        long h = 0;
        h = combine(h, srcIp & 0xFFFFFFFFL);
        h = combine(h, dstIp & 0xFFFFFFFFL);
        h = combine(h, srcPort & 0xFFFFL);
        h = combine(h, dstPort & 0xFFFFL);
        h = combine(h, protocol & 0xFFL);
        return h;
    }

    private static long combine(long h, long value) {
        // h ^= value + 0x9e3779b9 + (h << 6) + (h >> 2);  (h >> 2 is unsigned in C++)
        return h ^ (value + 0x9e3779b9L + (h << 6) + (h >>> 2));
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof FiveTuple)) return false;
        FiveTuple other = (FiveTuple) o;
        return srcIp == other.srcIp
                && dstIp == other.dstIp
                && srcPort == other.srcPort
                && dstPort == other.dstPort
                && protocol == other.protocol;
    }

    @Override
    public int hashCode() {
        long h = hash64();
        return (int) (h ^ (h >>> 32));
    }

    private static String formatIp(int ip) {
        return ((ip) & 0xFF) + "."
                + ((ip >>> 8) & 0xFF) + "."
                + ((ip >>> 16) & 0xFF) + "."
                + ((ip >>> 24) & 0xFF);
    }

    @Override
    public String toString() {
        String proto = protocol == 6 ? "TCP" : protocol == 17 ? "UDP" : "?";
        return formatIp(srcIp) + ":" + srcPort + " -> " + formatIp(dstIp) + ":" + dstPort
                + " (" + proto + ")";
    }

    /**
     * Parse a dotted-decimal IPv4 string into the 32-bit representation used by
     * this class. Faithful port of the C++ {@code parseIP}: first octet lands in
     * the least-significant byte.
     */
    public static int parseIp(String ip) {
        int result = 0;
        int octet = 0;
        int shift = 0;
        for (int i = 0; i < ip.length(); i++) {
            char c = ip.charAt(i);
            if (c == '.') {
                result |= (octet << shift);
                shift += 8;
                octet = 0;
            } else if (c >= '0' && c <= '9') {
                octet = octet * 10 + (c - '0');
            }
        }
        return result | (octet << shift);
    }
}
