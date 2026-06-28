package com.dpi.tracker;

import com.dpi.core.AppType;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.locks.ReadWriteLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * Aggregates statistics across all per-FP {@link ConnectionTracker}s. Faithful
 * port of the C++ {@code GlobalConnectionTable}.
 */
public class GlobalConnectionTable {
    private final List<ConnectionTracker> trackers;
    private final ReadWriteLock lock = new ReentrantReadWriteLock();

    /** Aggregated cross-FP stats. Ported from C++ {@code GlobalStats}. */
    public static final class GlobalStats {
        public long totalActiveConnections;
        public long totalConnectionsSeen;
        public final Map<AppType, Long> appDistribution = new HashMap<>();
        public final List<Map.Entry<String, Long>> topDomains = new ArrayList<>();
    }

    public GlobalConnectionTable(int numFps) {
        trackers = new ArrayList<>();
        for (int i = 0; i < numFps; i++) {
            trackers.add(null);
        }
    }

    public void registerTracker(int fpId, ConnectionTracker tracker) {
        lock.writeLock().lock();
        try {
            if (fpId >= 0 && fpId < trackers.size()) {
                trackers.set(fpId, tracker);
            }
        } finally {
            lock.writeLock().unlock();
        }
    }

    public GlobalStats getGlobalStats() {
        lock.readLock().lock();
        try {
            GlobalStats stats = new GlobalStats();
            Map<String, Long> domainCounts = new HashMap<>();

            for (ConnectionTracker tracker : trackers) {
                if (tracker == null) {
                    continue;
                }
                ConnectionTracker.TrackerStats ts = tracker.getStats();
                stats.totalActiveConnections += ts.activeConnections;
                stats.totalConnectionsSeen += ts.totalConnectionsSeen;

                tracker.forEach(conn -> {
                    stats.appDistribution.merge(conn.appType, 1L, Long::sum);
                    if (conn.sni != null && !conn.sni.isEmpty()) {
                        domainCounts.merge(conn.sni, 1L, Long::sum);
                    }
                });
            }

            List<Map.Entry<String, Long>> domainVec = new ArrayList<>(domainCounts.entrySet());
            domainVec.sort(Comparator.comparingLong((Map.Entry<String, Long> e) -> e.getValue()).reversed());
            int count = Math.min(domainVec.size(), 20);
            stats.topDomains.addAll(domainVec.subList(0, count));
            return stats;
        } finally {
            lock.readLock().unlock();
        }
    }

    public String generateReport() {
        GlobalStats stats = getGlobalStats();
        StringBuilder ss = new StringBuilder();
        ss.append("\n╔══════════════════════════════════════════════════════════════╗\n");
        ss.append("║               CONNECTION STATISTICS REPORT                    ║\n");
        ss.append("╠══════════════════════════════════════════════════════════════╣\n");
        ss.append(String.format("║ Active Connections:     %10d                          ║%n",
                stats.totalActiveConnections));
        ss.append(String.format("║ Total Connections Seen: %10d                          ║%n",
                stats.totalConnectionsSeen));
        ss.append("╠══════════════════════════════════════════════════════════════╣\n");
        ss.append("║                    APPLICATION BREAKDOWN                      ║\n");
        ss.append("╠══════════════════════════════════════════════════════════════╣\n");

        long total = 0;
        for (long v : stats.appDistribution.values()) {
            total += v;
        }

        List<Map.Entry<AppType, Long>> sortedApps = new ArrayList<>(stats.appDistribution.entrySet());
        sortedApps.sort(Comparator.comparingLong((Map.Entry<AppType, Long> e) -> e.getValue()).reversed());

        for (Map.Entry<AppType, Long> e : sortedApps) {
            double pct = total > 0 ? (100.0 * e.getValue() / total) : 0;
            ss.append(String.format(Locale.US, "║ %-20s%10d (%5.1f%%)           ║%n",
                    e.getKey().displayName(), e.getValue(), pct));
        }

        if (!stats.topDomains.isEmpty()) {
            ss.append("╠══════════════════════════════════════════════════════════════╣\n");
            ss.append("║                      TOP DOMAINS                             ║\n");
            ss.append("╠══════════════════════════════════════════════════════════════╣\n");
            for (Map.Entry<String, Long> e : stats.topDomains) {
                String domain = e.getKey();
                if (domain.length() > 35) {
                    domain = domain.substring(0, 32) + "...";
                }
                ss.append(String.format("║ %-40s%10d           ║%n", domain, e.getValue()));
            }
        }

        ss.append("╚══════════════════════════════════════════════════════════════╝\n");
        return ss.toString();
    }
}
