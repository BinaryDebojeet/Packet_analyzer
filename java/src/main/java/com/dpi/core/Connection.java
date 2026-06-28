package com.dpi.core;

/**
 * Per-flow connection entry tracked by the fast path. Ported from the C++
 * {@code struct Connection}. Timestamps use {@link System#nanoTime} (a monotonic
 * clock, equivalent to the C++ {@code steady_clock}).
 */
public class Connection {
    public FiveTuple tuple;
    public ConnectionState state = ConnectionState.NEW;
    public AppType appType = AppType.UNKNOWN;
    public String sni = "";  // Server Name Indication (if detected)

    public long packetsIn = 0;
    public long packetsOut = 0;
    public long bytesIn = 0;
    public long bytesOut = 0;

    public long firstSeenNanos;
    public long lastSeenNanos;

    public PacketAction action = PacketAction.FORWARD;

    // For TCP state tracking
    public boolean synSeen = false;
    public boolean synAckSeen = false;
    public boolean finSeen = false;
}
