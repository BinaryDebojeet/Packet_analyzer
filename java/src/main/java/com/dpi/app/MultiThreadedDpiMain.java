package com.dpi.app;

import com.dpi.core.AppClassifier;
import com.dpi.core.AppType;
import com.dpi.core.FiveTuple;
import com.dpi.inspect.HttpHostExtractor;
import com.dpi.inspect.SniExtractor;
import com.dpi.mt.ThreadSafeQueue;
import com.dpi.parser.PacketParser;
import com.dpi.parser.ParsedPacket;
import com.dpi.pcap.PcapReader;
import com.dpi.pcap.PcapWriter;
import com.dpi.pcap.RawPacket;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Multi-threaded DPI engine (v2.0). Faithful, self-contained port of the C++
 * {@code dpi_mt.cpp} — the multi-threaded version highlighted in the README.
 *
 * <p>This intentionally mirrors {@code dpi_mt.cpp}'s own lightweight classes
 * (Packet/FlowEntry/Rules/Stats/FastPath/LoadBalancer/DPIEngine) rather than the
 * "enterprise" {@code com.dpi.mt} pipeline, keeping the two README "star"
 * programs independent just as the C++ project did.
 *
 * <p>Pipeline: Reader → LB threads → FP threads → Output writer thread.
 */
public final class MultiThreadedDpiMain {
    private MultiThreadedDpiMain() {
    }

    // ---- Packet job (self-contained) ----
    static final class Packet {
        int id;
        long tsSec;
        long tsUsec;
        FiveTuple tuple;
        byte[] data;
        int tcpFlags;
        int payloadOffset;
        int payloadLength;
    }

    // ---- Flow entry ----
    static final class FlowEntry {
        FiveTuple tuple;
        AppType appType = AppType.UNKNOWN;
        String sni = "";
        long packets = 0;
        long bytes = 0;
        boolean blocked = false;
        boolean classified = false;
    }

    // ---- Blocking rules (thread-safe) ----
    static final class Rules {
        private final Object lock = new Object();
        private final java.util.Set<Integer> blockedIps = new java.util.HashSet<>();
        private final java.util.Set<AppType> blockedApps = new java.util.HashSet<>();
        private final List<String> blockedDomains = new ArrayList<>();

        void blockIP(String ip) {
            synchronized (lock) {
                blockedIps.add(FiveTuple.parseIp(ip));
            }
            System.out.println("[Rules] Blocked IP: " + ip);
        }

        void blockApp(String app) {
            AppType type = AppType.fromDisplayName(app);
            synchronized (lock) {
                if (type != null) {
                    blockedApps.add(type);
                    System.out.println("[Rules] Blocked app: " + app);
                    return;
                }
            }
            if (type == null) {
                System.err.println("[Rules] Unknown app: " + app);
            }
        }

        void blockDomain(String domain) {
            synchronized (lock) {
                blockedDomains.add(domain);
            }
            System.out.println("[Rules] Blocked domain: " + domain);
        }

        boolean isBlocked(int srcIp, AppType app, String sni) {
            synchronized (lock) {
                if (blockedIps.contains(srcIp)) {
                    return true;
                }
                if (blockedApps.contains(app)) {
                    return true;
                }
                for (String dom : blockedDomains) {
                    if (sni.contains(dom)) {
                        return true;
                    }
                }
                return false;
            }
        }
    }

    // ---- Statistics ----
    static final class Stats {
        final AtomicLong totalPackets = new AtomicLong();
        final AtomicLong totalBytes = new AtomicLong();
        final AtomicLong forwarded = new AtomicLong();
        final AtomicLong dropped = new AtomicLong();
        final AtomicLong tcpPackets = new AtomicLong();
        final AtomicLong udpPackets = new AtomicLong();

        final Object appLock = new Object();
        final Map<AppType, Long> appCounts = new HashMap<>();
        final Map<String, AppType> detectedSnis = new HashMap<>();

        void recordApp(AppType app, String sni) {
            synchronized (appLock) {
                appCounts.merge(app, 1L, Long::sum);
                if (sni != null && !sni.isEmpty()) {
                    detectedSnis.put(sni, app);
                }
            }
        }
    }

    // ---- Fast Path (one per FP thread) ----
    static final class FastPath {
        private final int id;
        private final Rules rules;
        private final Stats stats;
        private final ThreadSafeQueue<Packet> outputQueue;
        private final ThreadSafeQueue<Packet> inputQueue = new ThreadSafeQueue<>(10000);
        private final Map<FiveTuple, FlowEntry> flows = new HashMap<>();

        private final AtomicBoolean running = new AtomicBoolean(false);
        private Thread thread;
        private final AtomicLong processed = new AtomicLong();

        FastPath(int id, Rules rules, Stats stats, ThreadSafeQueue<Packet> outputQueue) {
            this.id = id;
            this.rules = rules;
            this.stats = stats;
            this.outputQueue = outputQueue;
        }

        void start() {
            running.set(true);
            thread = new Thread(this::run, "FP-" + id);
            thread.start();
        }

        void stop() {
            running.set(false);
            inputQueue.shutdown();
            if (thread != null) {
                try {
                    thread.join();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        }

        ThreadSafeQueue<Packet> queue() {
            return inputQueue;
        }

        long processed() {
            return processed.get();
        }

        private void run() {
            while (running.get()) {
                Optional<Packet> pktOpt = inputQueue.popWithTimeout(100);
                if (pktOpt.isEmpty()) {
                    continue;
                }
                processed.incrementAndGet();
                Packet pkt = pktOpt.get();

                FlowEntry flow = flows.computeIfAbsent(pkt.tuple, t -> new FlowEntry());
                if (flow.packets == 0) {
                    flow.tuple = pkt.tuple;
                }
                flow.packets++;
                flow.bytes += pkt.data.length;

                if (!flow.classified) {
                    classifyFlow(pkt, flow);
                }

                if (!flow.blocked) {
                    flow.blocked = rules.isBlocked(pkt.tuple.srcIp, flow.appType, flow.sni);
                }

                stats.recordApp(flow.appType, flow.sni);

                if (flow.blocked) {
                    stats.dropped.incrementAndGet();
                } else {
                    stats.forwarded.incrementAndGet();
                    outputQueue.push(pkt);
                }
            }
        }

        private void classifyFlow(Packet pkt, FlowEntry flow) {
            // TLS SNI for HTTPS
            if (pkt.tuple.dstPort == 443 && pkt.payloadLength > 5) {
                Optional<String> sni = SniExtractor.extract(pkt.data, pkt.payloadOffset, pkt.payloadLength);
                if (sni.isPresent()) {
                    flow.sni = sni.get();
                    flow.appType = AppClassifier.sniToAppType(sni.get());
                    flow.classified = true;
                    return;
                }
            }

            // HTTP Host
            if (pkt.tuple.dstPort == 80 && pkt.payloadLength > 10) {
                Optional<String> host = HttpHostExtractor.extract(pkt.data, pkt.payloadOffset, pkt.payloadLength);
                if (host.isPresent()) {
                    flow.sni = host.get();
                    flow.appType = AppClassifier.sniToAppType(host.get());
                    flow.classified = true;
                    return;
                }
            }

            // DNS
            if (pkt.tuple.dstPort == 53 || pkt.tuple.srcPort == 53) {
                flow.appType = AppType.DNS;
                flow.classified = true;
                return;
            }

            // Port-based fallback (not marked classified — may learn SNI later)
            if (pkt.tuple.dstPort == 443) {
                flow.appType = AppType.HTTPS;
            } else if (pkt.tuple.dstPort == 80) {
                flow.appType = AppType.HTTP;
            }
        }
    }

    // ---- Load Balancer (one per LB thread) ----
    static final class LoadBalancer {
        private final int id;
        private final List<FastPath> fps;
        private final int numFps;
        private final ThreadSafeQueue<Packet> inputQueue = new ThreadSafeQueue<>(10000);

        private final AtomicBoolean running = new AtomicBoolean(false);
        private Thread thread;
        private final AtomicLong dispatched = new AtomicLong();

        LoadBalancer(int id, List<FastPath> fps) {
            this.id = id;
            this.fps = fps;
            this.numFps = fps.size();
        }

        void start() {
            running.set(true);
            thread = new Thread(this::run, "LB-" + id);
            thread.start();
        }

        void stop() {
            running.set(false);
            inputQueue.shutdown();
            if (thread != null) {
                try {
                    thread.join();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        }

        ThreadSafeQueue<Packet> queue() {
            return inputQueue;
        }

        long dispatched() {
            return dispatched.get();
        }

        private void run() {
            while (running.get()) {
                Optional<Packet> pktOpt = inputQueue.popWithTimeout(100);
                if (pktOpt.isEmpty()) {
                    continue;
                }
                Packet pkt = pktOpt.get();
                int fpIdx = (int) Long.remainderUnsigned(pkt.tuple.hash64(), numFps);
                fps.get(fpIdx).queue().push(pkt);
                dispatched.incrementAndGet();
            }
        }
    }

    // ---- DPI Engine ----
    static final class DpiEngine {
        static final class Config {
            int numLbs = 2;
            int fpsPerLb = 2;
        }

        private final Config config;
        private final Rules rules = new Rules();
        private final Stats stats = new Stats();
        private final ThreadSafeQueue<Packet> outputQueue = new ThreadSafeQueue<>(10000);
        private final List<FastPath> fps = new ArrayList<>();
        private final List<LoadBalancer> lbs = new ArrayList<>();

        DpiEngine(Config cfg) {
            this.config = cfg;
            int totalFps = cfg.numLbs * cfg.fpsPerLb;

            System.out.println();
            System.out.println("╔══════════════════════════════════════════════════════════════╗");
            System.out.println("║              DPI ENGINE v2.0 (Multi-threaded)                 ║");
            System.out.println("╠══════════════════════════════════════════════════════════════╣");
            System.out.printf("║ Load Balancers: %2d    FPs per LB: %2d    Total FPs: %2d     ║%n",
                    cfg.numLbs, cfg.fpsPerLb, totalFps);
            System.out.println("╚══════════════════════════════════════════════════════════════╝");
            System.out.println();

            for (int i = 0; i < totalFps; i++) {
                fps.add(new FastPath(i, rules, stats, outputQueue));
            }
            for (int lb = 0; lb < cfg.numLbs; lb++) {
                int start = lb * cfg.fpsPerLb;
                List<FastPath> lbFps = new ArrayList<>();
                for (int i = 0; i < cfg.fpsPerLb; i++) {
                    lbFps.add(fps.get(start + i));
                }
                lbs.add(new LoadBalancer(lb, lbFps));
            }
        }

        void blockIP(String ip) {
            rules.blockIP(ip);
        }

        void blockApp(String app) {
            rules.blockApp(app);
        }

        void blockDomain(String dom) {
            rules.blockDomain(dom);
        }

        boolean process(String inputFile, String outputFile) throws IOException {
            try (PcapReader reader = new PcapReader(); PcapWriter writer = new PcapWriter()) {
                if (!reader.open(inputFile)) {
                    return false;
                }
                if (!writer.open(outputFile)) {
                    System.err.println("Cannot open output file");
                    return false;
                }
                writer.writeGlobalHeader(reader.getGlobalHeader());

                for (FastPath fp : fps) {
                    fp.start();
                }
                for (LoadBalancer lb : lbs) {
                    lb.start();
                }

                AtomicBoolean outputRunning = new AtomicBoolean(true);
                Thread outputThread = new Thread(() -> {
                    while (outputRunning.get() || outputQueue.size() > 0) {
                        Optional<Packet> pktOpt = outputQueue.popWithTimeout(50);
                        if (pktOpt.isEmpty()) {
                            continue;
                        }
                        Packet pkt = pktOpt.get();
                        try {
                            writer.writePacket(pkt.tsSec, pkt.tsUsec, pkt.data);
                        } catch (IOException e) {
                            System.err.println("[OutputWriter] Error: " + e.getMessage());
                        }
                    }
                }, "OutputWriter");
                outputThread.start();

                System.out.println("[Reader] Processing packets...");
                ParsedPacket parsed = new ParsedPacket();
                int pktId = 0;

                RawPacket raw;
                while ((raw = reader.readNextPacket()) != null) {
                    if (!PacketParser.parse(raw, parsed)) {
                        continue;
                    }
                    if (!parsed.hasIp || (!parsed.hasTcp && !parsed.hasUdp)) {
                        continue;
                    }

                    Packet pkt = new Packet();
                    pkt.id = pktId++;
                    pkt.tsSec = raw.header.tsSec;
                    pkt.tsUsec = raw.header.tsUsec;
                    pkt.tcpFlags = parsed.tcpFlags;
                    pkt.data = raw.data;

                    pkt.tuple = new FiveTuple(
                            FiveTuple.parseIp(parsed.srcIp),
                            FiveTuple.parseIp(parsed.destIp),
                            parsed.srcPort,
                            parsed.destPort,
                            parsed.protocol);

                    // Compute payload offset
                    pkt.payloadOffset = 14;  // Ethernet
                    if (pkt.data.length > 14) {
                        int ipIhl = pkt.data[14] & 0x0F;
                        pkt.payloadOffset += ipIhl * 4;
                        if (parsed.hasTcp && pkt.payloadOffset + 12 < pkt.data.length) {
                            int tcpOff = (pkt.data[pkt.payloadOffset + 12] >> 4) & 0x0F;
                            pkt.payloadOffset += tcpOff * 4;
                        } else if (parsed.hasUdp) {
                            pkt.payloadOffset += 8;
                        }
                        if (pkt.payloadOffset < pkt.data.length) {
                            pkt.payloadLength = pkt.data.length - pkt.payloadOffset;
                        } else {
                            pkt.payloadLength = 0;
                        }
                    }

                    stats.totalPackets.incrementAndGet();
                    stats.totalBytes.addAndGet(pkt.data.length);
                    if (parsed.hasTcp) {
                        stats.tcpPackets.incrementAndGet();
                    } else if (parsed.hasUdp) {
                        stats.udpPackets.incrementAndGet();
                    }

                    int lbIdx = (int) Long.remainderUnsigned(pkt.tuple.hash64(), lbs.size());
                    lbs.get(lbIdx).queue().push(pkt);
                }

                System.out.println("[Reader] Done reading " + pktId + " packets");

                // Wait for queues to drain
                sleep(500);

                for (LoadBalancer lb : lbs) {
                    lb.stop();
                }
                for (FastPath fp : fps) {
                    fp.stop();
                }

                outputRunning.set(false);
                outputQueue.shutdown();
                try {
                    outputThread.join();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }

            printReport();
            return true;
        }

        private void printReport() {
            System.out.println();
            System.out.println("╔══════════════════════════════════════════════════════════════╗");
            System.out.println("║                      PROCESSING REPORT                        ║");
            System.out.println("╠══════════════════════════════════════════════════════════════╣");
            System.out.printf("║ Total Packets:      %12d                           ║%n", stats.totalPackets.get());
            System.out.printf("║ Total Bytes:        %12d                           ║%n", stats.totalBytes.get());
            System.out.printf("║ TCP Packets:        %12d                           ║%n", stats.tcpPackets.get());
            System.out.printf("║ UDP Packets:        %12d                           ║%n", stats.udpPackets.get());
            System.out.println("╠══════════════════════════════════════════════════════════════╣");
            System.out.printf("║ Forwarded:          %12d                           ║%n", stats.forwarded.get());
            System.out.printf("║ Dropped:            %12d                           ║%n", stats.dropped.get());

            System.out.println("╠══════════════════════════════════════════════════════════════╣");
            System.out.println("║ THREAD STATISTICS                                             ║");
            for (int i = 0; i < lbs.size(); i++) {
                System.out.printf("║   LB%d dispatched:   %12d                           ║%n", i, lbs.get(i).dispatched());
            }
            for (int i = 0; i < fps.size(); i++) {
                System.out.printf("║   FP%d processed:    %12d                           ║%n", i, fps.get(i).processed());
            }

            System.out.println("╠══════════════════════════════════════════════════════════════╣");
            System.out.println("║                   APPLICATION BREAKDOWN                       ║");
            System.out.println("╠══════════════════════════════════════════════════════════════╣");

            synchronized (stats.appLock) {
                List<Map.Entry<AppType, Long>> sorted = new ArrayList<>(stats.appCounts.entrySet());
                sorted.sort(Comparator.comparingLong((Map.Entry<AppType, Long> e) -> e.getValue()).reversed());

                long total = stats.totalPackets.get();
                for (Map.Entry<AppType, Long> e : sorted) {
                    double pct = total > 0 ? 100.0 * e.getValue() / total : 0;
                    int barLen = (int) (pct / 5);
                    String bar = "#".repeat(Math.max(0, barLen));
                    System.out.printf(Locale.US, "║ %-15s%8d %5.1f%% %-20s  ║%n",
                            e.getKey().displayName(), e.getValue(), pct, bar);
                }

                System.out.println("╚══════════════════════════════════════════════════════════════╝");

                if (!stats.detectedSnis.isEmpty()) {
                    System.out.println("\n[Detected Domains/SNIs]");
                    for (Map.Entry<String, AppType> e : stats.detectedSnis.entrySet()) {
                        System.out.println("  - " + e.getKey() + " -> " + e.getValue().displayName());
                    }
                }
            }
        }
    }

    private static void printUsage(String prog) {
        System.out.println();
        System.out.println("DPI Engine v2.0 - Multi-threaded Deep Packet Inspection");
        System.out.println("========================================================");
        System.out.println();
        System.out.println("Usage: " + prog + " <input.pcap> <output.pcap> [options]");
        System.out.println();
        System.out.println("Options:");
        System.out.println("  --block-ip <ip>        Block source IP");
        System.out.println("  --block-app <app>      Block application (YouTube, Facebook, etc.)");
        System.out.println("  --block-domain <dom>   Block domain (substring match)");
        System.out.println("  --lbs <n>              Number of load balancer threads (default: 2)");
        System.out.println("  --fps <n>              FP threads per LB (default: 2)");
        System.out.println();
        System.out.println("Example:");
        System.out.println("  " + prog + " capture.pcap filtered.pcap --block-app YouTube --block-ip 192.168.1.50");
    }

    public static void main(String[] args) throws IOException {
        if (args.length < 2) {
            printUsage("MultiThreadedDpiMain");
            System.exit(1);
        }

        String input = args[0];
        String output = args[1];

        DpiEngine.Config cfg = new DpiEngine.Config();
        List<String> blockIps = new ArrayList<>();
        List<String> blockApps = new ArrayList<>();
        List<String> blockDomains = new ArrayList<>();

        for (int i = 2; i < args.length; i++) {
            String arg = args[i];
            if (arg.equals("--block-ip") && i + 1 < args.length) {
                blockIps.add(args[++i]);
            } else if (arg.equals("--block-app") && i + 1 < args.length) {
                blockApps.add(args[++i]);
            } else if (arg.equals("--block-domain") && i + 1 < args.length) {
                blockDomains.add(args[++i]);
            } else if (arg.equals("--lbs") && i + 1 < args.length) {
                cfg.numLbs = Integer.parseInt(args[++i]);
            } else if (arg.equals("--fps") && i + 1 < args.length) {
                cfg.fpsPerLb = Integer.parseInt(args[++i]);
            }
        }

        DpiEngine engine = new DpiEngine(cfg);
        for (String ip : blockIps) {
            engine.blockIP(ip);
        }
        for (String app : blockApps) {
            engine.blockApp(app);
        }
        for (String dom : blockDomains) {
            engine.blockDomain(dom);
        }

        if (!engine.process(input, output)) {
            System.exit(1);
        }

        System.out.println("\nOutput written to: " + output);
    }

    private static void sleep(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
