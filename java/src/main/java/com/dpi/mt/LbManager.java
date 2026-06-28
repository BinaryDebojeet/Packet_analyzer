package com.dpi.mt;

import com.dpi.core.FiveTuple;
import com.dpi.core.PacketJob;

import java.util.ArrayList;
import java.util.List;

/**
 * Creates and manages a pool of {@link LoadBalancer} threads. Faithful port of
 * the C++ {@code LBManager}.
 */
public class LbManager {

    /** Aggregated LB stats. Ported from C++ {@code AggregatedStats}. */
    public static final class AggregatedStats {
        public long totalReceived;
        public long totalDispatched;
    }

    private final List<LoadBalancer> lbs = new ArrayList<>();
    private final int fpsPerLb;

    public LbManager(int numLbs, int fpsPerLb, List<ThreadSafeQueue<PacketJob>> fpQueues) {
        this.fpsPerLb = fpsPerLb;
        for (int lbId = 0; lbId < numLbs; lbId++) {
            int fpStart = lbId * fpsPerLb;
            List<ThreadSafeQueue<PacketJob>> lbFpQueues = new ArrayList<>();
            for (int i = 0; i < fpsPerLb; i++) {
                lbFpQueues.add(fpQueues.get(fpStart + i));
            }
            lbs.add(new LoadBalancer(lbId, lbFpQueues, fpStart));
        }
        System.out.println("[LBManager] Created " + numLbs + " load balancers, " + fpsPerLb + " FPs each");
    }

    public void startAll() {
        for (LoadBalancer lb : lbs) {
            lb.start();
        }
    }

    public void stopAll() {
        for (LoadBalancer lb : lbs) {
            lb.stop();
        }
    }

    /** Select the LB for a packet via consistent hashing (first level). */
    public LoadBalancer getLBForPacket(FiveTuple tuple) {
        int lbIndex = (int) Long.remainderUnsigned(tuple.hash64(), lbs.size());
        return lbs.get(lbIndex);
    }

    public LoadBalancer getLB(int id) {
        return lbs.get(id);
    }

    public int getNumLBs() {
        return lbs.size();
    }

    public AggregatedStats getAggregatedStats() {
        AggregatedStats stats = new AggregatedStats();
        for (LoadBalancer lb : lbs) {
            LoadBalancer.LBStats s = lb.getStats();
            stats.totalReceived += s.packetsReceived;
            stats.totalDispatched += s.packetsDispatched;
        }
        return stats;
    }
}
