package com.dpi.tracker;

import com.dpi.core.AppType;
import com.dpi.core.Connection;
import com.dpi.core.ConnectionState;
import com.dpi.core.FiveTuple;
import com.dpi.core.PacketAction;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

/**
 * Per-flow connection table for one fast-path thread. Faithful port of the C++
 * {@code ConnectionTracker}.
 *
 * <p>Each FP owns its own tracker and is the only thread touching it (flows are
 * consistently hashed to a single FP), so no internal locking is required — this
 * matches the C++ design.
 */
public class ConnectionTracker {
    private final int fpId;
    private final int maxConnections;

    private final Map<FiveTuple, Connection> connections = new HashMap<>();

    private long totalSeen = 0;
    private long classifiedCount = 0;
    private long blockedCount = 0;

    /** Aggregate counts for this tracker. Ported from C++ {@code TrackerStats}. */
    public static final class TrackerStats {
        public long activeConnections;
        public long totalConnectionsSeen;
        public long classifiedConnections;
        public long blockedConnections;
    }

    public ConnectionTracker(int fpId) {
        this(fpId, 100000);
    }

    public ConnectionTracker(int fpId, int maxConnections) {
        this.fpId = fpId;
        this.maxConnections = maxConnections;
    }

    public Connection getOrCreateConnection(FiveTuple tuple) {
        Connection existing = connections.get(tuple);
        if (existing != null) {
            return existing;
        }
        if (connections.size() >= maxConnections) {
            evictOldest();
        }
        Connection conn = new Connection();
        conn.tuple = tuple;
        conn.state = ConnectionState.NEW;
        conn.firstSeenNanos = System.nanoTime();
        conn.lastSeenNanos = conn.firstSeenNanos;
        connections.put(tuple, conn);
        totalSeen++;
        return conn;
    }

    public Connection getConnection(FiveTuple tuple) {
        Connection conn = connections.get(tuple);
        if (conn != null) {
            return conn;
        }
        // Try reverse tuple for bidirectional matching.
        return connections.get(tuple.reverse());
    }

    public void updateConnection(Connection conn, long packetSize, boolean isOutbound) {
        if (conn == null) {
            return;
        }
        conn.lastSeenNanos = System.nanoTime();
        if (isOutbound) {
            conn.packetsOut++;
            conn.bytesOut += packetSize;
        } else {
            conn.packetsIn++;
            conn.bytesIn += packetSize;
        }
    }

    public void classifyConnection(Connection conn, AppType app, String sni) {
        if (conn == null) {
            return;
        }
        if (conn.state != ConnectionState.CLASSIFIED) {
            conn.appType = app;
            conn.sni = sni;
            conn.state = ConnectionState.CLASSIFIED;
            classifiedCount++;
        }
    }

    public void blockConnection(Connection conn) {
        if (conn == null) {
            return;
        }
        conn.state = ConnectionState.BLOCKED;
        conn.action = PacketAction.DROP;
        blockedCount++;
    }

    public void closeConnection(FiveTuple tuple) {
        Connection conn = connections.get(tuple);
        if (conn != null) {
            conn.state = ConnectionState.CLOSED;
        }
    }

    /** Remove timed-out or closed connections; returns the number removed. */
    public long cleanupStale(long timeoutSeconds) {
        long now = System.nanoTime();
        long timeoutNanos = timeoutSeconds * 1_000_000_000L;
        long removed = 0;
        var it = connections.entrySet().iterator();
        while (it.hasNext()) {
            Connection conn = it.next().getValue();
            long age = now - conn.lastSeenNanos;
            if (age > timeoutNanos || conn.state == ConnectionState.CLOSED) {
                it.remove();
                removed++;
            }
        }
        return removed;
    }

    public List<Connection> getAllConnections() {
        return new ArrayList<>(connections.values());
    }

    public long getActiveCount() {
        return connections.size();
    }

    public TrackerStats getStats() {
        TrackerStats stats = new TrackerStats();
        stats.activeConnections = connections.size();
        stats.totalConnectionsSeen = totalSeen;
        stats.classifiedConnections = classifiedCount;
        stats.blockedConnections = blockedCount;
        return stats;
    }

    public void clear() {
        connections.clear();
    }

    public void forEach(Consumer<Connection> callback) {
        for (Connection conn : connections.values()) {
            callback.accept(conn);
        }
    }

    public int getFpId() {
        return fpId;
    }

    private void evictOldest() {
        if (connections.isEmpty()) {
            return;
        }
        FiveTuple oldestKey = null;
        long oldestSeen = Long.MAX_VALUE;
        for (Map.Entry<FiveTuple, Connection> e : connections.entrySet()) {
            if (e.getValue().lastSeenNanos < oldestSeen) {
                oldestSeen = e.getValue().lastSeenNanos;
                oldestKey = e.getKey();
            }
        }
        if (oldestKey != null) {
            connections.remove(oldestKey);
        }
    }
}
