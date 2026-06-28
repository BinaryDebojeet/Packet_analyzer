package com.dpi.app;

import com.dpi.mt.DpiEngine;

import java.util.ArrayList;
import java.util.List;

/**
 * Entry point for the multi-threaded "enterprise" {@link DpiEngine}. Faithful
 * port of the C++ {@code main_dpi.cpp}.
 */
public final class EngineDpiMain {
    private EngineDpiMain() {
    }

    private static void printUsage(String program) {
        System.out.println();
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║                    DPI ENGINE v1.0                            ║");
        System.out.println("║               Deep Packet Inspection System                   ║");
        System.out.println("╚══════════════════════════════════════════════════════════════╝");
        System.out.println();
        System.out.println("Usage: " + program + " <input.pcap> <output.pcap> [options]");
        System.out.println();
        System.out.println("Arguments:");
        System.out.println("  input.pcap     Input PCAP file (captured user traffic)");
        System.out.println("  output.pcap    Output PCAP file (filtered traffic to internet)");
        System.out.println();
        System.out.println("Options:");
        System.out.println("  --block-ip <ip>        Block packets from source IP");
        System.out.println("  --block-app <app>      Block application (e.g., YouTube, Facebook)");
        System.out.println("  --block-domain <dom>   Block domain (supports wildcards: *.facebook.com)");
        System.out.println("  --rules <file>         Load blocking rules from file");
        System.out.println("  --lbs <n>              Number of load balancer threads (default: 2)");
        System.out.println("  --fps <n>              FP threads per LB (default: 2)");
        System.out.println("  --verbose              Enable verbose output");
        System.out.println();
        System.out.println("Supported Apps for Blocking:");
        System.out.println("  Google, YouTube, Facebook, Instagram, Twitter/X, Netflix, Amazon,");
        System.out.println("  Microsoft, Apple, WhatsApp, Telegram, TikTok, Spotify, Zoom, Discord, GitHub");
    }

    public static void main(String[] args) {
        if (args.length < 2) {
            printUsage("EngineDpiMain");
            System.exit(1);
        }

        String inputFile = args[0];
        String outputFile = args[1];

        DpiEngine.Config config = new DpiEngine.Config();
        config.numLoadBalancers = 2;
        config.fpsPerLb = 2;

        List<String> blockIps = new ArrayList<>();
        List<String> blockApps = new ArrayList<>();
        List<String> blockDomains = new ArrayList<>();
        String rulesFile = "";

        for (int i = 2; i < args.length; i++) {
            String arg = args[i];
            switch (arg) {
                case "--block-ip":
                    if (i + 1 < args.length) blockIps.add(args[++i]);
                    break;
                case "--block-app":
                    if (i + 1 < args.length) blockApps.add(args[++i]);
                    break;
                case "--block-domain":
                    if (i + 1 < args.length) blockDomains.add(args[++i]);
                    break;
                case "--rules":
                    if (i + 1 < args.length) rulesFile = args[++i];
                    break;
                case "--lbs":
                    if (i + 1 < args.length) config.numLoadBalancers = Integer.parseInt(args[++i]);
                    break;
                case "--fps":
                    if (i + 1 < args.length) config.fpsPerLb = Integer.parseInt(args[++i]);
                    break;
                case "--verbose":
                    config.verbose = true;
                    break;
                case "--help":
                case "-h":
                    printUsage("EngineDpiMain");
                    return;
                default:
                    // ignore unknown args, matching the C++ behavior
            }
        }

        DpiEngine engine = new DpiEngine(config);
        if (!engine.initialize()) {
            System.err.println("Failed to initialize DPI engine");
            System.exit(1);
        }

        if (!rulesFile.isEmpty()) {
            engine.loadRules(rulesFile);
        }
        for (String ip : blockIps) {
            engine.blockIP(ip);
        }
        for (String app : blockApps) {
            engine.blockApp(app);
        }
        for (String domain : blockDomains) {
            engine.blockDomain(domain);
        }

        if (!engine.processFile(inputFile, outputFile)) {
            System.err.println("Failed to process file");
            System.exit(1);
        }

        System.out.println("\nProcessing complete!");
        System.out.println("Output written to: " + outputFile);
    }
}
