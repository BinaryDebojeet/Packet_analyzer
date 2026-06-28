package com.dpi.mt;

import com.dpi.core.AppClassifier;
import com.dpi.core.AppType;
import com.dpi.core.Connection;
import com.dpi.core.ConnectionState;
import com.dpi.core.PacketAction;
import com.dpi.core.PacketJob;
import com.dpi.inspect.DnsExtractor;
import com.dpi.inspect.HttpHostExtractor;
import com.dpi.inspect.SniExtractor;
import com.dpi.parser.ProtocolConstants;
import com.dpi.rules.RuleManager;
import com.dpi.tracker.ConnectionTracker;

import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Fast-path worker thread: connection tracking, DPI (SNI/Host/DNS), rule
 * matching, and forward/drop decisions. Faithful port of the C++
 * {@code FastPathProcessor}.
 */
public class FastPathProcessor {

    /** Per-FP statistics snapshot. Ported from C++ {@code FPStats}. */
    public static final class FPStats {
        public long packetsProcessed;
        public long packetsForwarded;
        public long packetsDropped;
        public long connectionsTracked;
        public long sniExtractions;
        public long classificationHits;
    }

    private final int fpId;
    private final ThreadSafeQueue<PacketJob> inputQueue = new ThreadSafeQueue<>(10000);
    private final ConnectionTracker connTracker;
    private final RuleManager ruleManager;
    private final PacketOutputCallback outputCallback;

    private final AtomicLong packetsProcessed = new AtomicLong();
    private final AtomicLong packetsForwarded = new AtomicLong();
    private final AtomicLong packetsDropped = new AtomicLong();
    private final AtomicLong sniExtractions = new AtomicLong();
    private final AtomicLong classificationHits = new AtomicLong();

    private final AtomicBoolean running = new AtomicBoolean(false);
    private Thread thread;

    public FastPathProcessor(int fpId, RuleManager ruleManager, PacketOutputCallback outputCallback) {
        this.fpId = fpId;
        this.ruleManager = ruleManager;
        this.outputCallback = outputCallback;
        this.connTracker = new ConnectionTracker(fpId);
    }

    public void start() {
        if (running.get()) {
            return;
        }
        running.set(true);
        thread = new Thread(this::run, "FP-" + fpId);
        thread.start();
        System.out.println("[FP" + fpId + "] Started");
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
        System.out.println("[FP" + fpId + "] Stopped (processed " + packetsProcessed.get() + " packets)");
    }

    public ThreadSafeQueue<PacketJob> getInputQueue() {
        return inputQueue;
    }

    public ConnectionTracker getConnectionTracker() {
        return connTracker;
    }

    public int getId() {
        return fpId;
    }

    public boolean isRunning() {
        return running.get();
    }

    private void run() {
        while (running.get()) {
            Optional<PacketJob> jobOpt = inputQueue.popWithTimeout(100);
            if (jobOpt.isEmpty()) {
                connTracker.cleanupStale(300);
                continue;
            }

            packetsProcessed.incrementAndGet();
            PacketJob job = jobOpt.get();
            PacketAction action = processPacket(job);

            if (outputCallback != null) {
                outputCallback.onPacket(job, action);
            }

            if (action == PacketAction.DROP) {
                packetsDropped.incrementAndGet();
            } else {
                packetsForwarded.incrementAndGet();
            }
        }
    }

    private PacketAction processPacket(PacketJob job) {
        Connection conn = connTracker.getOrCreateConnection(job.tuple);
        if (conn == null) {
            return PacketAction.FORWARD;
        }

        // All packets from the user are treated as outbound in this model.
        connTracker.updateConnection(conn, job.data.length, true);

        if (job.tuple.protocol == 6) {  // TCP
            updateTcpState(conn, job.tcpFlags);
        }

        if (conn.state == ConnectionState.BLOCKED) {
            return PacketAction.DROP;
        }

        if (conn.state != ConnectionState.CLASSIFIED && job.payloadLength > 0) {
            inspectPayload(job, conn);
        }

        return checkRules(job, conn);
    }

    private void inspectPayload(PacketJob job, Connection conn) {
        if (job.payloadLength == 0 || job.payloadOffset >= job.data.length) {
            return;
        }

        if (tryExtractSni(job, conn)) {
            return;
        }
        if (tryExtractHttpHost(job, conn)) {
            return;
        }

        if (job.tuple.dstPort == 53 || job.tuple.srcPort == 53) {
            Optional<String> domain = DnsExtractor.extractQuery(job.data, job.payloadOffset, job.payloadLength);
            if (domain.isPresent()) {
                connTracker.classifyConnection(conn, AppType.DNS, domain.get());
                return;
            }
        }

        if (job.tuple.dstPort == 80) {
            connTracker.classifyConnection(conn, AppType.HTTP, "");
        } else if (job.tuple.dstPort == 443) {
            connTracker.classifyConnection(conn, AppType.HTTPS, "");
        }
    }

    private boolean tryExtractSni(PacketJob job, Connection conn) {
        if (job.tuple.dstPort != 443 && job.payloadLength < 50) {
            return false;
        }
        if (job.payloadOffset >= job.data.length || job.payloadLength == 0) {
            return false;
        }
        Optional<String> sni = SniExtractor.extract(job.data, job.payloadOffset, job.payloadLength);
        if (sni.isPresent()) {
            sniExtractions.incrementAndGet();
            AppType app = AppClassifier.sniToAppType(sni.get());
            connTracker.classifyConnection(conn, app, sni.get());
            if (app != AppType.UNKNOWN && app != AppType.HTTPS) {
                classificationHits.incrementAndGet();
            }
            return true;
        }
        return false;
    }

    private boolean tryExtractHttpHost(PacketJob job, Connection conn) {
        if (job.tuple.dstPort != 80) {
            return false;
        }
        if (job.payloadOffset >= job.data.length || job.payloadLength == 0) {
            return false;
        }
        Optional<String> host = HttpHostExtractor.extract(job.data, job.payloadOffset, job.payloadLength);
        if (host.isPresent()) {
            AppType app = AppClassifier.sniToAppType(host.get());
            connTracker.classifyConnection(conn, app, host.get());
            if (app != AppType.UNKNOWN && app != AppType.HTTP) {
                classificationHits.incrementAndGet();
            }
            return true;
        }
        return false;
    }

    private PacketAction checkRules(PacketJob job, Connection conn) {
        if (ruleManager == null) {
            return PacketAction.FORWARD;
        }
        Optional<RuleManager.BlockReason> reason = ruleManager.shouldBlock(
                job.tuple.srcIp, job.tuple.dstPort, conn.appType, conn.sni);
        if (reason.isPresent()) {
            RuleManager.BlockReason r = reason.get();
            StringBuilder ss = new StringBuilder();
            ss.append("[FP").append(fpId).append("] BLOCKED packet: ");
            switch (r.type) {
                case IP:
                    ss.append("IP ").append(r.detail);
                    break;
                case APP:
                    ss.append("App ").append(r.detail);
                    break;
                case DOMAIN:
                    ss.append("Domain ").append(r.detail);
                    break;
                case PORT:
                    ss.append("Port ").append(r.detail);
                    break;
                default:
                    break;
            }
            System.out.println(ss);
            connTracker.blockConnection(conn);
            return PacketAction.DROP;
        }
        return PacketAction.FORWARD;
    }

    private void updateTcpState(Connection conn, int tcpFlags) {
        int syn = ProtocolConstants.SYN;
        int ack = ProtocolConstants.ACK;
        int fin = ProtocolConstants.FIN;
        int rst = ProtocolConstants.RST;

        if ((tcpFlags & syn) != 0) {
            if ((tcpFlags & ack) != 0) {
                conn.synAckSeen = true;
            } else {
                conn.synSeen = true;
            }
        }
        if (conn.synSeen && conn.synAckSeen && (tcpFlags & ack) != 0) {
            if (conn.state == ConnectionState.NEW) {
                conn.state = ConnectionState.ESTABLISHED;
            }
        }
        if ((tcpFlags & fin) != 0) {
            conn.finSeen = true;
        }
        if ((tcpFlags & rst) != 0) {
            conn.state = ConnectionState.CLOSED;
        }
        if (conn.finSeen && (tcpFlags & ack) != 0) {
            conn.state = ConnectionState.CLOSED;
        }
    }

    public FPStats getStats() {
        FPStats stats = new FPStats();
        stats.packetsProcessed = packetsProcessed.get();
        stats.packetsForwarded = packetsForwarded.get();
        stats.packetsDropped = packetsDropped.get();
        stats.connectionsTracked = connTracker.getActiveCount();
        stats.sniExtractions = sniExtractions.get();
        stats.classificationHits = classificationHits.get();
        return stats;
    }
}
