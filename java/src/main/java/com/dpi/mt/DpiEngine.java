package com.dpi.mt;

import com.dpi.core.AppType;
import com.dpi.core.DpiStats;
import com.dpi.core.FiveTuple;
import com.dpi.core.PacketAction;
import com.dpi.core.PacketJob;
import com.dpi.parser.PacketParser;
import com.dpi.parser.ParsedPacket;
import com.dpi.pcap.PcapReader;
import com.dpi.pcap.PcapWriter;
import com.dpi.pcap.RawPacket;
import com.dpi.rules.RuleManager;
import com.dpi.tracker.GlobalConnectionTable;

import java.io.IOException;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Main orchestrator wiring Reader → Load Balancers → Fast Paths → Output Writer.
 * Faithful port of the C++ {@code DPIEngine} (the "enterprise" engine behind
 * {@code main_dpi.cpp}).
 */
public class DpiEngine {

    /** Engine configuration. Ported from C++ {@code DPIEngine::Config}. */
    public static final class Config {
        public int numLoadBalancers = 2;
        public int fpsPerLb = 2;
        public int queueSize = 10000;
        public String rulesFile = "";
        public boolean verbose = false;
    }

    private final Config config;

    private RuleManager ruleManager;
    private GlobalConnectionTable globalConnTable;
    private FpManager fpManager;
    private LbManager lbManager;

    private final ThreadSafeQueue<PacketJob> outputQueue = new ThreadSafeQueue<>(10000);
    private Thread outputThread;
    private PcapWriter outputWriter;
    private final Object outputLock = new Object();

    private final DpiStats stats = new DpiStats();

    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicBoolean processingComplete = new AtomicBoolean(false);
    private Thread readerThread;

    public DpiEngine(Config config) {
        this.config = config;
        System.out.println();
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║                    DPI ENGINE v1.0                            ║");
        System.out.println("║               Deep Packet Inspection System                   ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.println("║ Configuration:                                                ║");
        System.out.printf("║   Load Balancers:    %3d                                       ║%n", config.numLoadBalancers);
        System.out.printf("║   FPs per LB:        %3d                                       ║%n", config.fpsPerLb);
        System.out.printf("║   Total FP threads:  %3d                                       ║%n",
                config.numLoadBalancers * config.fpsPerLb);
        System.out.println("╚══════════════════════════════════════════════════════════════╝");
    }

    public boolean initialize() {
        ruleManager = new RuleManager();
        if (config.rulesFile != null && !config.rulesFile.isEmpty()) {
            ruleManager.loadRules(config.rulesFile);
        }

        PacketOutputCallback outputCb = this::handleOutput;

        int totalFps = config.numLoadBalancers * config.fpsPerLb;
        fpManager = new FpManager(totalFps, ruleManager, outputCb);
        lbManager = new LbManager(config.numLoadBalancers, config.fpsPerLb, fpManager.getQueues());

        globalConnTable = new GlobalConnectionTable(totalFps);
        for (int i = 0; i < totalFps; i++) {
            globalConnTable.registerTracker(i, fpManager.getFP(i).getConnectionTracker());
        }

        System.out.println("[DPIEngine] Initialized successfully");
        return true;
    }

    public void start() {
        if (running.get()) {
            return;
        }
        running.set(true);
        processingComplete.set(false);

        outputThread = new Thread(this::outputThreadFunc, "OutputWriter");
        outputThread.start();

        fpManager.startAll();
        lbManager.startAll();
        System.out.println("[DPIEngine] All threads started");
    }

    public void stop() {
        if (!running.get()) {
            return;
        }
        running.set(false);

        if (lbManager != null) {
            lbManager.stopAll();
        }
        if (fpManager != null) {
            fpManager.stopAll();
        }

        outputQueue.shutdown();
        if (outputThread != null) {
            try {
                outputThread.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        System.out.println("[DPIEngine] All threads stopped");
    }

    public void waitForCompletion() {
        if (readerThread != null) {
            try {
                readerThread.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        sleep(500);
        processingComplete.set(true);
    }

    public boolean processFile(String inputFile, String outputFile) {
        System.out.println();
        System.out.println("[DPIEngine] Processing: " + inputFile);
        System.out.println("[DPIEngine] Output to:  " + outputFile);
        System.out.println();

        if (ruleManager == null) {
            if (!initialize()) {
                return false;
            }
        }

        outputWriter = new PcapWriter();
        if (!outputWriter.open(outputFile)) {
            System.err.println("[DPIEngine] Error: Cannot open output file");
            return false;
        }

        start();

        readerThread = new Thread(() -> readerThreadFunc(inputFile), "Reader");
        readerThread.start();

        waitForCompletion();
        sleep(200);
        stop();

        synchronized (outputLock) {
            outputWriter.close();
        }

        System.out.print(generateReport());
        System.out.print(fpManager.generateClassificationReport());
        return true;
    }

    private void readerThreadFunc(String inputFile) {
        try (PcapReader reader = new PcapReader()) {
            if (!reader.open(inputFile)) {
                System.err.println("[Reader] Error: Cannot open input file");
                return;
            }

            try {
                synchronized (outputLock) {
                    outputWriter.writeGlobalHeader(reader.getGlobalHeader());
                }
            } catch (IOException e) {
                System.err.println("[Reader] Error writing output header: " + e.getMessage());
            }

            ParsedPacket parsed = new ParsedPacket();
            int packetId = 0;
            System.out.println("[Reader] Starting packet processing...");

            RawPacket raw;
            while ((raw = reader.readNextPacket()) != null) {
                if (!PacketParser.parse(raw, parsed)) {
                    continue;
                }
                if (!parsed.hasIp || (!parsed.hasTcp && !parsed.hasUdp)) {
                    continue;
                }

                PacketJob job = createPacketJob(raw, parsed, packetId++);

                stats.totalPackets.incrementAndGet();
                stats.totalBytes.addAndGet(raw.data.length);
                if (parsed.hasTcp) {
                    stats.tcpPackets.incrementAndGet();
                } else if (parsed.hasUdp) {
                    stats.udpPackets.incrementAndGet();
                }

                lbManager.getLBForPacket(job.tuple).getInputQueue().push(job);
            }

            System.out.println("[Reader] Finished reading " + packetId + " packets");
        }
    }

    private PacketJob createPacketJob(RawPacket raw, ParsedPacket parsed, int packetId) {
        PacketJob job = new PacketJob();
        job.packetId = packetId;
        job.tsSec = raw.header.tsSec;
        job.tsUsec = raw.header.tsUsec;

        job.tuple = new FiveTuple(
                FiveTuple.parseIp(parsed.srcIp),
                FiveTuple.parseIp(parsed.destIp),
                parsed.srcPort,
                parsed.destPort,
                parsed.protocol);

        job.tcpFlags = parsed.tcpFlags;
        job.data = raw.data;

        job.ethOffset = 0;
        job.ipOffset = 14;  // Ethernet header is 14 bytes

        if (job.data.length > 14) {
            int ipIhl = job.data[14] & 0x0F;
            int ipHeaderLen = ipIhl * 4;
            job.transportOffset = 14 + ipHeaderLen;

            if (parsed.hasTcp && job.data.length > job.transportOffset + 12) {
                int tcpDataOffset = (job.data[job.transportOffset + 12] >> 4) & 0x0F;
                job.payloadOffset = job.transportOffset + tcpDataOffset * 4;
            } else if (parsed.hasUdp) {
                job.payloadOffset = job.transportOffset + 8;  // UDP header is 8 bytes
            }

            if (job.payloadOffset > 0 && job.payloadOffset < job.data.length) {
                job.payloadLength = job.data.length - job.payloadOffset;
            }
        }
        return job;
    }

    private void outputThreadFunc() {
        while (running.get() || !outputQueue.isEmpty()) {
            Optional<PacketJob> jobOpt = outputQueue.popWithTimeout(100);
            jobOpt.ifPresent(this::writeOutputPacket);
        }
    }

    private void handleOutput(PacketJob job, PacketAction action) {
        if (action == PacketAction.DROP) {
            stats.droppedPackets.incrementAndGet();
            return;
        }
        stats.forwardedPackets.incrementAndGet();
        outputQueue.push(job);
    }

    private void writeOutputPacket(PacketJob job) {
        synchronized (outputLock) {
            if (outputWriter == null || !outputWriter.isOpen()) {
                return;
            }
            try {
                outputWriter.writePacket(job.tsSec, job.tsUsec, job.data);
            } catch (IOException e) {
                System.err.println("[OutputWriter] Error: " + e.getMessage());
            }
        }
    }

    // ---- Rule management API ----

    public void blockIP(String ip) {
        if (ruleManager != null) ruleManager.blockIP(ip);
    }

    public void unblockIP(String ip) {
        if (ruleManager != null) ruleManager.unblockIP(ip);
    }

    public void blockApp(AppType app) {
        if (ruleManager != null) ruleManager.blockApp(app);
    }

    public void blockApp(String appName) {
        AppType app = AppType.fromDisplayName(appName);
        if (app != null) {
            blockApp(app);
        } else {
            System.err.println("[DPIEngine] Unknown app: " + appName);
        }
    }

    public void unblockApp(AppType app) {
        if (ruleManager != null) ruleManager.unblockApp(app);
    }

    public void unblockApp(String appName) {
        AppType app = AppType.fromDisplayName(appName);
        if (app != null) {
            unblockApp(app);
        }
    }

    public void blockDomain(String domain) {
        if (ruleManager != null) ruleManager.blockDomain(domain);
    }

    public void unblockDomain(String domain) {
        if (ruleManager != null) ruleManager.unblockDomain(domain);
    }

    public boolean loadRules(String filename) {
        return ruleManager != null && ruleManager.loadRules(filename);
    }

    public boolean saveRules(String filename) {
        return ruleManager != null && ruleManager.saveRules(filename);
    }

    // ---- Reporting ----

    public String generateReport() {
        StringBuilder ss = new StringBuilder();
        ss.append("\n╔══════════════════════════════════════════════════════════════╗\n");
        ss.append("║                    DPI ENGINE STATISTICS                      ║\n");
        ss.append("╠══════════════════════════════════════════════════════════════╣\n");
        ss.append("║ PACKET STATISTICS                                             ║\n");
        ss.append(String.format("║   Total Packets:      %12d                        ║%n", stats.totalPackets.get()));
        ss.append(String.format("║   Total Bytes:        %12d                        ║%n", stats.totalBytes.get()));
        ss.append(String.format("║   TCP Packets:        %12d                        ║%n", stats.tcpPackets.get()));
        ss.append(String.format("║   UDP Packets:        %12d                        ║%n", stats.udpPackets.get()));

        ss.append("╠══════════════════════════════════════════════════════════════╣\n");
        ss.append("║ FILTERING STATISTICS                                          ║\n");
        ss.append(String.format("║   Forwarded:          %12d                        ║%n", stats.forwardedPackets.get()));
        ss.append(String.format("║   Dropped/Blocked:    %12d                        ║%n", stats.droppedPackets.get()));

        long total = stats.totalPackets.get();
        if (total > 0) {
            double dropRate = 100.0 * stats.droppedPackets.get() / total;
            ss.append(String.format(Locale.US, "║   Drop Rate:          %11.2f%%                        ║%n", dropRate));
        }

        if (lbManager != null) {
            LbManager.AggregatedStats lbStats = lbManager.getAggregatedStats();
            ss.append("╠══════════════════════════════════════════════════════════════╣\n");
            ss.append("║ LOAD BALANCER STATISTICS                                      ║\n");
            ss.append(String.format("║   LB Received:        %12d                        ║%n", lbStats.totalReceived));
            ss.append(String.format("║   LB Dispatched:      %12d                        ║%n", lbStats.totalDispatched));
        }

        if (fpManager != null) {
            FpManager.AggregatedStats fpStats = fpManager.getAggregatedStats();
            ss.append("╠══════════════════════════════════════════════════════════════╣\n");
            ss.append("║ FAST PATH STATISTICS                                          ║\n");
            ss.append(String.format("║   FP Processed:       %12d                        ║%n", fpStats.totalProcessed));
            ss.append(String.format("║   FP Forwarded:       %12d                        ║%n", fpStats.totalForwarded));
            ss.append(String.format("║   FP Dropped:         %12d                        ║%n", fpStats.totalDropped));
            ss.append(String.format("║   Active Connections: %12d                        ║%n", fpStats.totalConnections));
        }

        if (ruleManager != null) {
            RuleManager.RuleStats ruleStats = ruleManager.getStats();
            ss.append("╠══════════════════════════════════════════════════════════════╣\n");
            ss.append("║ BLOCKING RULES                                                ║\n");
            ss.append(String.format("║   Blocked IPs:        %12d                        ║%n", ruleStats.blockedIps));
            ss.append(String.format("║   Blocked Apps:       %12d                        ║%n", ruleStats.blockedApps));
            ss.append(String.format("║   Blocked Domains:    %12d                        ║%n", ruleStats.blockedDomains));
            ss.append(String.format("║   Blocked Ports:      %12d                        ║%n", ruleStats.blockedPorts));
        }

        ss.append("╚══════════════════════════════════════════════════════════════╝\n");
        return ss.toString();
    }

    public String generateClassificationReport() {
        return fpManager != null ? fpManager.generateClassificationReport() : "";
    }

    public DpiStats getStats() {
        return stats;
    }

    public RuleManager getRuleManager() {
        return ruleManager;
    }

    public Config getConfig() {
        return config;
    }

    public boolean isRunning() {
        return running.get();
    }

    public void printStatus() {
        System.out.println("\n--- Live Status ---");
        System.out.println("Packets: " + stats.totalPackets.get()
                + " | Forwarded: " + stats.forwardedPackets.get()
                + " | Dropped: " + stats.droppedPackets.get());
        if (fpManager != null) {
            System.out.println("Connections: " + fpManager.getAggregatedStats().totalConnections);
        }
    }

    private static void sleep(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
