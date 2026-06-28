package com.dpi.core;

import java.util.concurrent.atomic.AtomicLong;

/**
 * Engine-wide statistics. Ported from the C++ {@code struct DPIStats}; the C++
 * {@code std::atomic<uint64_t>} fields become {@link AtomicLong}.
 */
public class DpiStats {
    public final AtomicLong totalPackets = new AtomicLong();
    public final AtomicLong totalBytes = new AtomicLong();
    public final AtomicLong forwardedPackets = new AtomicLong();
    public final AtomicLong droppedPackets = new AtomicLong();
    public final AtomicLong tcpPackets = new AtomicLong();
    public final AtomicLong udpPackets = new AtomicLong();
    public final AtomicLong otherPackets = new AtomicLong();
    public final AtomicLong activeConnections = new AtomicLong();
}
