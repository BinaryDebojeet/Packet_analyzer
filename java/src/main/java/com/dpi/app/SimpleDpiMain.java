package com.dpi.app;

import com.dpi.core.AppClassifier;
import com.dpi.core.AppType;
import com.dpi.core.FiveTuple;
import com.dpi.inspect.HttpHostExtractor;
import com.dpi.inspect.SniExtractor;
import com.dpi.parser.PacketParser;
import com.dpi.parser.ParsedPacket;
import com.dpi.pcap.PcapReader;
import com.dpi.pcap.PcapWriter;
import com.dpi.pcap.RawPacket;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Single-threaded "working" DPI engine. Faithful port of the C++
 * {@code main_working.cpp} (the simple version highlighted in the README).
 */
public final class SimpleDpiMain {
    private SimpleDpiMain() {
    }

    /** Simplified per-flow tracking. Ported from the C++ {@code struct Flow}. */
    private static final class Flow {
        FiveTuple tuple;
        AppType appType = AppType.UNKNOWN;
        String sni = "";
        long packets = 0;
        long bytes = 0;
        boolean blocked = false;
    }

    /** Blocking rules. Ported from the C++ {@code class BlockingRules}. */
    private static final class BlockingRules {
        final Set<Integer> blockedIps = new HashSet<>();
        final Set<AppType> blockedApps = new HashSet<>();
        final List<String> blockedDomains = new ArrayList<>();  // substring match

        void blockIP(String ip) {
            blockedIps.add(FiveTuple.parseIp(ip));
            System.out.println("[Rules] Blocked IP: " + ip);
        }

        void blockApp(String app) {
            AppType type = AppType.fromDisplayName(app);
            if (type != null) {
                blockedApps.add(type);
                System.out.println("[Rules] Blocked app: " + app);
            } else {
                System.err.println("[Rules] Unknown app: " + app);
            }
        }

        void blockDomain(String domain) {
            blockedDomains.add(domain);
            System.out.println("[Rules] Blocked domain: " + domain);
        }

        boolean isBlocked(int srcIp, AppType app, String sni) {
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

    private static void printUsage(String prog) {
        System.out.println();
        System.out.println("DPI Engine - Deep Packet Inspection System");
        System.out.println("==========================================");
        System.out.println();
        System.out.println("Usage: " + prog + " <input.pcap> <output.pcap> [options]");
        System.out.println();
        System.out.println("Options:");
        System.out.println("  --block-ip <ip>        Block traffic from source IP");
        System.out.println("  --block-app <app>      Block application (YouTube, Facebook, etc.)");
        System.out.println("  --block-domain <dom>   Block domain (substring match)");
        System.out.println();
        System.out.println("Example:");
        System.out.println("  " + prog + " capture.pcap filtered.pcap --block-app YouTube --block-ip 192.168.1.50");
    }

    public static void main(String[] args) throws IOException {
        if (args.length < 2) {
            printUsage("SimpleDpiMain");
            System.exit(1);
        }

        String inputFile = args[0];
        String outputFile = args[1];

        BlockingRules rules = new BlockingRules();
        for (int i = 2; i < args.length; i++) {
            String arg = args[i];
            if (arg.equals("--block-ip") && i + 1 < args.length) {
                rules.blockIP(args[++i]);
            } else if (arg.equals("--block-app") && i + 1 < args.length) {
                rules.blockApp(args[++i]);
            } else if (arg.equals("--block-domain") && i + 1 < args.length) {
                rules.blockDomain(args[++i]);
            }
        }

        System.out.println();
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║                    DPI ENGINE v1.0                            ║");
        System.out.println("╚══════════════════════════════════════════════════════════════╝");
        System.out.println();

        try (PcapReader reader = new PcapReader(); PcapWriter writer = new PcapWriter()) {
            if (!reader.open(inputFile)) {
                System.exit(1);
            }
            if (!writer.open(outputFile)) {
                System.exit(1);
            }
            writer.writeGlobalHeader(reader.getGlobalHeader());

            Map<FiveTuple, Flow> flows = new HashMap<>();
            long totalPackets = 0;
            long forwarded = 0;
            long dropped = 0;
            Map<AppType, Long> appStats = new HashMap<>();

            ParsedPacket parsed = new ParsedPacket();
            System.out.println("[DPI] Processing packets...");

            RawPacket raw;
            while ((raw = reader.readNextPacket()) != null) {
                totalPackets++;

                if (!PacketParser.parse(raw, parsed)) {
                    continue;
                }
                if (!parsed.hasIp || (!parsed.hasTcp && !parsed.hasUdp)) {
                    continue;
                }

                FiveTuple tuple = new FiveTuple(
                        FiveTuple.parseIp(parsed.srcIp),
                        FiveTuple.parseIp(parsed.destIp),
                        parsed.srcPort,
                        parsed.destPort,
                        parsed.protocol);

                Flow flow = flows.computeIfAbsent(tuple, t -> new Flow());
                if (flow.packets == 0) {
                    flow.tuple = tuple;
                }
                flow.packets++;
                flow.bytes += raw.data.length;

                // SNI extraction for HTTPS (port 443)
                if ((flow.appType == AppType.UNKNOWN || flow.appType == AppType.HTTPS)
                        && flow.sni.isEmpty() && parsed.hasTcp && parsed.destPort == 443) {
                    int payloadOffset = 14;
                    int ipIhl = raw.data[14] & 0x0F;
                    payloadOffset += ipIhl * 4;
                    if (payloadOffset + 12 < raw.data.length) {
                        int tcpOffset = (raw.data[payloadOffset + 12] >> 4) & 0x0F;
                        payloadOffset += tcpOffset * 4;
                        if (payloadOffset < raw.data.length) {
                            int payloadLen = raw.data.length - payloadOffset;
                            if (payloadLen > 5) {
                                Optional<String> sni = SniExtractor.extract(raw.data, payloadOffset, payloadLen);
                                if (sni.isPresent()) {
                                    flow.sni = sni.get();
                                    flow.appType = AppClassifier.sniToAppType(sni.get());
                                }
                            }
                        }
                    }
                }

                // HTTP Host extraction (port 80)
                if ((flow.appType == AppType.UNKNOWN || flow.appType == AppType.HTTP)
                        && flow.sni.isEmpty() && parsed.hasTcp && parsed.destPort == 80) {
                    int payloadOffset = 14;
                    int ipIhl = raw.data[14] & 0x0F;
                    payloadOffset += ipIhl * 4;
                    if (payloadOffset + 12 < raw.data.length) {
                        int tcpOffset = (raw.data[payloadOffset + 12] >> 4) & 0x0F;
                        payloadOffset += tcpOffset * 4;
                        if (payloadOffset < raw.data.length) {
                            int payloadLen = raw.data.length - payloadOffset;
                            Optional<String> host = HttpHostExtractor.extract(raw.data, payloadOffset, payloadLen);
                            if (host.isPresent()) {
                                flow.sni = host.get();
                                flow.appType = AppClassifier.sniToAppType(host.get());
                            }
                        }
                    }
                }

                // DNS classification
                if (flow.appType == AppType.UNKNOWN && (parsed.destPort == 53 || parsed.srcPort == 53)) {
                    flow.appType = AppType.DNS;
                }

                // Port-based fallback
                if (flow.appType == AppType.UNKNOWN) {
                    if (parsed.destPort == 443) {
                        flow.appType = AppType.HTTPS;
                    } else if (parsed.destPort == 80) {
                        flow.appType = AppType.HTTP;
                    }
                }

                // Blocking rules
                if (!flow.blocked) {
                    flow.blocked = rules.isBlocked(tuple.srcIp, flow.appType, flow.sni);
                    if (flow.blocked) {
                        StringBuilder msg = new StringBuilder();
                        msg.append("[BLOCKED] ").append(parsed.srcIp).append(" -> ").append(parsed.destIp)
                                .append(" (").append(flow.appType.displayName());
                        if (!flow.sni.isEmpty()) {
                            msg.append(": ").append(flow.sni);
                        }
                        msg.append(")");
                        System.out.println(msg);
                    }
                }

                appStats.merge(flow.appType, 1L, Long::sum);

                if (flow.blocked) {
                    dropped++;
                } else {
                    forwarded++;
                    writer.writePacket(raw.header.tsSec, raw.header.tsUsec, raw.data);
                }
            }

            printReport(totalPackets, forwarded, dropped, flows, appStats);
            System.out.println("\nOutput written to: " + outputFile);
        }
    }

    private static void printReport(long totalPackets, long forwarded, long dropped,
                                    Map<FiveTuple, Flow> flows, Map<AppType, Long> appStats) {
        System.out.println();
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║                      PROCESSING REPORT                       ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.printf("║ Total Packets:      %10d                             ║%n", totalPackets);
        System.out.printf("║ Forwarded:          %10d                             ║%n", forwarded);
        System.out.printf("║ Dropped:            %10d                             ║%n", dropped);
        System.out.printf("║ Active Flows:       %10d                             ║%n", flows.size());
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.println("║                    APPLICATION BREAKDOWN                     ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");

        List<Map.Entry<AppType, Long>> sorted = new ArrayList<>(appStats.entrySet());
        sorted.sort(Comparator.comparingLong((Map.Entry<AppType, Long> e) -> e.getValue()).reversed());

        for (Map.Entry<AppType, Long> e : sorted) {
            double pct = totalPackets > 0 ? 100.0 * e.getValue() / totalPackets : 0;
            int barLen = (int) (pct / 5);
            String bar = "#".repeat(Math.max(0, barLen));
            System.out.printf(java.util.Locale.US, "║ %-15s%8d %5.1f%% %-20s  ║%n",
                    e.getKey().displayName(), e.getValue(), pct, bar);
        }

        System.out.println("╚══════════════════════════════════════════════════════════════╝");

        System.out.println("\n[Detected Applications/Domains]");
        Map<String, AppType> uniqueSnis = new LinkedHashMap<>();
        for (Flow flow : flows.values()) {
            if (!flow.sni.isEmpty()) {
                uniqueSnis.put(flow.sni, flow.appType);
            }
        }
        for (Map.Entry<String, AppType> e : uniqueSnis.entrySet()) {
            System.out.println("  - " + e.getKey() + " -> " + e.getValue().displayName());
        }
    }
}
