package com.dpi.mt;

import com.dpi.core.FiveTuple;
import com.dpi.core.PacketJob;

import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Load-balancer thread: pulls packets from its input queue and dispatches each to
 * a fast-path queue chosen by consistent five-tuple hashing. Faithful port of the
 * C++ {@code LoadBalancer}.
 */
public class LoadBalancer {

    /** LB statistics snapshot. Ported from C++ {@code LBStats}. */
    public static final class LBStats {
        public long packetsReceived;
        public long packetsDispatched;
        public long[] perFpPackets;
    }

    private final int lbId;
    private final int fpStartId;
    private final int numFps;
    private final ThreadSafeQueue<PacketJob> inputQueue = new ThreadSafeQueue<>(10000);
    private final List<ThreadSafeQueue<PacketJob>> fpQueues;

    private final AtomicLong packetsReceived = new AtomicLong();
    private final AtomicLong packetsDispatched = new AtomicLong();
    private final long[] perFpCounts;

    private final AtomicBoolean running = new AtomicBoolean(false);
    private Thread thread;

    public LoadBalancer(int lbId, List<ThreadSafeQueue<PacketJob>> fpQueues, int fpStartId) {
        this.lbId = lbId;
        this.fpStartId = fpStartId;
        this.numFps = fpQueues.size();
        this.fpQueues = fpQueues;
        this.perFpCounts = new long[fpQueues.size()];
    }

    public void start() {
        if (running.get()) {
            return;
        }
        running.set(true);
        thread = new Thread(this::run, "LB-" + lbId);
        thread.start();
        System.out.println("[LB" + lbId + "] Started (serving FP" + fpStartId
                + "-FP" + (fpStartId + numFps - 1) + ")");
    }

    public void stop() {
        if (!running.get()) {
            return;
        }
        running.set(false);
        inputQueue.shutdown();
        if (thread != null) {
            try {
                thread.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        System.out.println("[LB" + lbId + "] Stopped");
    }

    public ThreadSafeQueue<PacketJob> getInputQueue() {
        return inputQueue;
    }

    public int getId() {
        return lbId;
    }

    public boolean isRunning() {
        return running.get();
    }

    private void run() {
        while (running.get()) {
            Optional<PacketJob> jobOpt = inputQueue.popWithTimeout(100);
            if (jobOpt.isEmpty()) {
                continue;
            }
            packetsReceived.incrementAndGet();
            PacketJob job = jobOpt.get();
            int fpIndex = selectFp(job.tuple);
            fpQueues.get(fpIndex).push(job);
            packetsDispatched.incrementAndGet();
            perFpCounts[fpIndex]++;
        }
    }

    private int selectFp(FiveTuple tuple) {
        return (int) Long.remainderUnsigned(tuple.hash64(), numFps);
    }

    public LBStats getStats() {
        LBStats stats = new LBStats();
        stats.packetsReceived = packetsReceived.get();
        stats.packetsDispatched = packetsDispatched.get();
        stats.perFpPackets = perFpCounts.clone();
        return stats;
    }
}
