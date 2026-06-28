package com.dpi.mt;

import com.dpi.core.AppType;
import com.dpi.core.PacketJob;
import com.dpi.rules.RuleManager;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Creates and manages a pool of {@link FastPathProcessor} threads. Faithful port
 * of the C++ {@code FPManager}.
 */
public class FpManager {

    /** Aggregated fast-path stats. Ported from C++ {@code AggregatedStats}. */
    public static final class AggregatedStats {
        public long totalProcessed;
        public long totalForwarded;
        public long totalDropped;
        public long totalConnections;
    }

    private final List<FastPathProcessor> fps = new ArrayList<>();

    public FpManager(int numFps, RuleManager ruleManager, PacketOutputCallback outputCallback) {
        for (int i = 0; i < numFps; i++) {
            fps.add(new FastPathProcessor(i, ruleManager, outputCallback));
        }
        System.out.println("[FPManager] Created " + numFps + " fast path processors");
    }

    public void startAll() {
        for (FastPathProcessor fp : fps) {
            fp.start();
        }
    }

    public void stopAll() {
        for (FastPathProcessor fp : fps) {
            fp.stop();
        }
    }

    public FastPathProcessor getFP(int id) {
        return fps.get(id);
    }

    public ThreadSafeQueue<PacketJob> getFPQueue(int id) {
        return fps.get(id).getInputQueue();
    }

    /** All FP input queues, in index order (for the LB manager). */
    public List<ThreadSafeQueue<PacketJob>> getQueues() {
        List<ThreadSafeQueue<PacketJob>> queues = new ArrayList<>();
        for (FastPathProcessor fp : fps) {
            queues.add(fp.getInputQueue());
        }
        return queues;
    }

    public int getNumFPs() {
        return fps.size();
    }

    public AggregatedStats getAggregatedStats() {
        AggregatedStats stats = new AggregatedStats();
        for (FastPathProcessor fp : fps) {
            FastPathProcessor.FPStats s = fp.getStats();
            stats.totalProcessed += s.packetsProcessed;
            stats.totalForwarded += s.packetsForwarded;
            stats.totalDropped += s.packetsDropped;
            stats.totalConnections += s.connectionsTracked;
        }
        return stats;
    }

    public String generateClassificationReport() {
        Map<AppType, Long> appCounts = new HashMap<>();
        long totalClassified = 0;
        long totalUnknown = 0;

        for (FastPathProcessor fp : fps) {
            for (var conn : fp.getConnectionTracker().getAllConnections()) {
                appCounts.merge(conn.appType, 1L, Long::sum);
                if (conn.appType == AppType.UNKNOWN) {
                    totalUnknown++;
                } else {
                    totalClassified++;
                }
            }
        }

        StringBuilder ss = new StringBuilder();
        ss.append("\n╔══════════════════════════════════════════════════════════════╗\n");
        ss.append("║                 APPLICATION CLASSIFICATION REPORT             ║\n");
        ss.append("╠══════════════════════════════════════════════════════════════╣\n");

        long total = totalClassified + totalUnknown;
        double classifiedPct = total > 0 ? (100.0 * totalClassified / total) : 0;
        double unknownPct = total > 0 ? (100.0 * totalUnknown / total) : 0;

        ss.append(String.format("║ Total Connections:    %10d                           ║%n", total));
        ss.append(String.format(Locale.US, "║ Classified:           %10d (%.1f%%)                  ║%n",
                totalClassified, classifiedPct));
        ss.append(String.format(Locale.US, "║ Unidentified:         %10d (%.1f%%)                  ║%n",
                totalUnknown, unknownPct));

        ss.append("╠══════════════════════════════════════════════════════════════╣\n");
        ss.append("║                    APPLICATION DISTRIBUTION                   ║\n");
        ss.append("╠══════════════════════════════════════════════════════════════╣\n");

        List<Map.Entry<AppType, Long>> sortedApps = new ArrayList<>(appCounts.entrySet());
        sortedApps.sort(Comparator.comparingLong((Map.Entry<AppType, Long> e) -> e.getValue()).reversed());

        for (Map.Entry<AppType, Long> e : sortedApps) {
            double pct = total > 0 ? (100.0 * e.getValue() / total) : 0;
            int barLen = (int) (pct / 5);
            String bar = "#".repeat(Math.max(0, barLen));
            ss.append(String.format(Locale.US, "║ %-15s%8d %5.1f%% %-20s   ║%n",
                    e.getKey().displayName(), e.getValue(), pct, bar));
        }

        ss.append("╚══════════════════════════════════════════════════════════════╝\n");
        return ss.toString();
    }
}
