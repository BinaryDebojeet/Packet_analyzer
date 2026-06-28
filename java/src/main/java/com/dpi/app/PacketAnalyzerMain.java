package com.dpi.app;

import com.dpi.parser.PacketParser;
import com.dpi.parser.ParsedPacket;
import com.dpi.parser.ProtocolConstants;
import com.dpi.pcap.PcapReader;
import com.dpi.pcap.RawPacket;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;

/**
 * Packet Analyzer — prints a human-readable summary of each packet. Faithful port
 * of the C++ {@code main.cpp}.
 */
public final class PacketAnalyzerMain {
    private static final DateTimeFormatter TS_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private PacketAnalyzerMain() {
    }

    private static void printPacketSummary(ParsedPacket pkt, int packetNum) {
        LocalDateTime time = LocalDateTime.ofInstant(Instant.ofEpochSecond(pkt.timestampSec), ZoneId.systemDefault());

        System.out.println("\n========== Packet #" + packetNum + " ==========");
        System.out.printf("Time: %s.%06d%n", TS_FMT.format(time), pkt.timestampUsec);

        System.out.println("\n[Ethernet]");
        System.out.println("  Source MAC:      " + pkt.srcMac);
        System.out.println("  Destination MAC: " + pkt.destMac);
        StringBuilder ether = new StringBuilder(String.format("  EtherType:       0x%04x", pkt.etherType));
        if (pkt.etherType == ProtocolConstants.ETHERTYPE_IPV4) {
            ether.append(" (IPv4)");
        } else if (pkt.etherType == ProtocolConstants.ETHERTYPE_IPV6) {
            ether.append(" (IPv6)");
        } else if (pkt.etherType == ProtocolConstants.ETHERTYPE_ARP) {
            ether.append(" (ARP)");
        }
        System.out.println(ether);

        if (pkt.hasIp) {
            System.out.println("\n[IPv" + pkt.ipVersion + "]");
            System.out.println("  Source IP:      " + pkt.srcIp);
            System.out.println("  Destination IP: " + pkt.destIp);
            System.out.println("  Protocol:       " + PacketParser.protocolToString(pkt.protocol));
            System.out.println("  TTL:            " + pkt.ttl);
        }

        if (pkt.hasTcp) {
            System.out.println("\n[TCP]");
            System.out.println("  Source Port:      " + pkt.srcPort);
            System.out.println("  Destination Port: " + pkt.destPort);
            System.out.println("  Sequence Number:  " + pkt.seqNumber);
            System.out.println("  Ack Number:       " + pkt.ackNumber);
            System.out.println("  Flags:            " + PacketParser.tcpFlagsToString(pkt.tcpFlags));
        }

        if (pkt.hasUdp) {
            System.out.println("\n[UDP]");
            System.out.println("  Source Port:      " + pkt.srcPort);
            System.out.println("  Destination Port: " + pkt.destPort);
        }

        if (pkt.payloadLength > 0) {
            System.out.println("\n[Payload]");
            System.out.println("  Length: " + pkt.payloadLength + " bytes");
            StringBuilder preview = new StringBuilder("  Preview: ");
            int previewLen = Math.min(pkt.payloadLength, 32);
            for (int i = 0; i < previewLen; i++) {
                preview.append(String.format("%02x ", pkt.data[pkt.payloadOffset + i] & 0xFF));
            }
            if (pkt.payloadLength > 32) {
                preview.append("...");
            }
            System.out.println(preview);
        }
    }

    private static void printUsage(String prog) {
        System.out.println("Usage: " + prog + " <pcap_file> [max_packets]");
        System.out.println("\nArguments:");
        System.out.println("  pcap_file   - Path to a .pcap file captured by Wireshark");
        System.out.println("  max_packets - (Optional) Maximum number of packets to display");
        System.out.println("\nExample:");
        System.out.println("  " + prog + " capture.pcap");
        System.out.println("  " + prog + " capture.pcap 10");
    }

    public static void main(String[] args) {
        System.out.println("====================================");
        System.out.println("     Packet Analyzer v1.0");
        System.out.println("====================================\n");

        if (args.length < 1) {
            printUsage("PacketAnalyzerMain");
            System.exit(1);
        }

        String filename = args[0];
        int maxPackets = -1;
        if (args.length >= 2) {
            maxPackets = Integer.parseInt(args[1]);
        }

        try (PcapReader reader = new PcapReader()) {
            if (!reader.open(filename)) {
                System.exit(1);
            }

            System.out.println("\n--- Reading packets ---");
            ParsedPacket parsed = new ParsedPacket();
            int packetCount = 0;
            int parseErrors = 0;

            RawPacket raw;
            while ((raw = reader.readNextPacket()) != null) {
                packetCount++;
                if (PacketParser.parse(raw, parsed)) {
                    printPacketSummary(parsed, packetCount);
                } else {
                    System.err.println("Warning: Failed to parse packet #" + packetCount);
                    parseErrors++;
                }
                if (maxPackets > 0 && packetCount >= maxPackets) {
                    System.out.println("\n(Stopped after " + maxPackets + " packets)");
                    break;
                }
            }

            System.out.println("\n====================================");
            System.out.println("Summary:");
            System.out.println("  Total packets read:  " + packetCount);
            System.out.println("  Parse errors:        " + parseErrors);
            System.out.println("====================================");
        }
    }
}
