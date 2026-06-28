package com.dpi.app;

import com.dpi.inspect.SniExtractor;
import com.dpi.parser.PacketParser;
import com.dpi.parser.ParsedPacket;
import com.dpi.pcap.PcapReader;
import com.dpi.pcap.RawPacket;

import java.util.Optional;

/**
 * Minimal single-threaded SNI test harness. Faithful port of the C++
 * {@code main_simple.cpp}.
 */
public final class SimpleSniMain {
    private SimpleSniMain() {
    }

    public static void main(String[] args) {
        if (args.length < 1) {
            System.err.println("Usage: SimpleSniMain <pcap_file>");
            System.exit(1);
        }

        try (PcapReader reader = new PcapReader()) {
            if (!reader.open(args[0])) {
                System.exit(1);
            }

            ParsedPacket parsed = new ParsedPacket();
            int count = 0;
            int tlsCount = 0;

            System.out.println("Processing packets...");

            RawPacket raw;
            while ((raw = reader.readNextPacket()) != null) {
                count++;
                if (!PacketParser.parse(raw, parsed)) {
                    continue;
                }
                if (!parsed.hasIp) {
                    continue;
                }

                StringBuilder line = new StringBuilder();
                line.append("Packet ").append(count).append(": ")
                        .append(parsed.srcIp).append(":").append(parsed.srcPort)
                        .append(" -> ").append(parsed.destIp).append(":").append(parsed.destPort);

                if (parsed.hasTcp && parsed.destPort == 443 && parsed.payloadLength > 0) {
                    int payloadOffset = 14;  // Ethernet
                    int ipIhl = raw.data[14] & 0x0F;
                    payloadOffset += ipIhl * 4;
                    int tcpOffset = (raw.data[payloadOffset + 12] >> 4) & 0x0F;
                    payloadOffset += tcpOffset * 4;

                    if (payloadOffset < raw.data.length) {
                        int payloadLen = raw.data.length - payloadOffset;
                        Optional<String> sni = SniExtractor.extract(raw.data, payloadOffset, payloadLen);
                        if (sni.isPresent()) {
                            line.append(" [SNI: ").append(sni.get()).append("]");
                            tlsCount++;
                        }
                    }
                }

                System.out.println(line);
            }

            System.out.println("\nTotal packets: " + count);
            System.out.println("SNI extracted: " + tlsCount);
        }
    }
}
