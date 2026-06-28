# DPI Engine — Java Port

This is a complete Java 17 port of the C++ Deep Packet Inspection engine in the
parent directory. Behavior, packet parsing, SNI/Host/DNS extraction, flow
hashing, blocking rules, and report formatting all match the original C++ code.
See the parent [`../README.md`](../README.md) for the full conceptual walkthrough
(networking background, how SNI extraction works, how blocking works); it applies
unchanged to this port.

> The original C++ sources are kept intact in `../src` and `../include` for
> reference. This `java/` folder is a self-contained Maven project.

## Layout

| Package | Responsibility | Ported from |
|---------|----------------|-------------|
| `com.dpi.pcap` | PCAP read/write, header structs | `pcap_reader.*` |
| `com.dpi.parser` | Ethernet/IPv4/TCP/UDP parsing | `packet_parser.*` |
| `com.dpi.inspect` | TLS SNI, HTTP Host, DNS, QUIC extraction | `sni_extractor.*` |
| `com.dpi.core` | `FiveTuple`, `AppType`, `Connection`, stats, classifier | `types.*` |
| `com.dpi.rules` | Thread-safe blocking rules | `rule_manager.*` |
| `com.dpi.tracker` | Per-FP flow table + global aggregation | `connection_tracker.*` |
| `com.dpi.mt` | Queue, load balancers, fast paths, orchestrator | `thread_safe_queue.h`, `load_balancer.*`, `fast_path.*`, `dpi_engine.*` |
| `com.dpi.app` | Five entry points (see below) | the five `main*.cpp` files |

### Byte-order note

`com.dpi.parser.PacketParser` decodes network (big-endian) protocol fields with
explicit shift/mask helpers, replacing the C++ `ntohs`/`ntohl` and
`platform.h`. `com.dpi.pcap.PcapReader` detects PCAP file endianness from the
magic number, exactly like the C++ reader.

## Entry points

| Java main class | C++ original | What it does |
|-----------------|--------------|--------------|
| `com.dpi.app.MultiThreadedDpiMain` | `dpi_mt.cpp` ★ | Multi-threaded DPI (Reader → LBs → FPs → Output) |
| `com.dpi.app.SimpleDpiMain` | `main_working.cpp` ★ | Single-threaded DPI |
| `com.dpi.app.EngineDpiMain` | `main_dpi.cpp` | The "enterprise" `DpiEngine` orchestrator |
| `com.dpi.app.PacketAnalyzerMain` | `main.cpp` | Prints a summary of each packet |
| `com.dpi.app.SimpleSniMain` | `main_simple.cpp` | Minimal SNI extraction test |

## Build

With Maven:

```bash
cd java
mvn package          # produces target/dpi-engine.jar (main = MultiThreadedDpiMain)
```

Without Maven (plain JDK 17+):

```bash
cd java
find src -name '*.java' > sources.txt
javac -d out @sources.txt
```

## Run

The default jar main class is the multi-threaded engine:

```bash
java -jar target/dpi-engine.jar ../test_dpi.pcap output.pcap
```

Or pick any entry point by class (works with `target/classes`, `out`, or the jar
on the classpath):

```bash
java -cp out com.dpi.app.MultiThreadedDpiMain ../test_dpi.pcap output.pcap \
    --block-app YouTube --block-ip 192.168.1.50 --lbs 2 --fps 2

java -cp out com.dpi.app.SimpleDpiMain     ../test_dpi.pcap output.pcap --block-app YouTube
java -cp out com.dpi.app.EngineDpiMain     ../test_dpi.pcap output.pcap --block-domain "*.tiktok.com"
java -cp out com.dpi.app.PacketAnalyzerMain ../test_dpi.pcap 10
java -cp out com.dpi.app.SimpleSniMain     ../test_dpi.pcap
```

### Console encoding

The reports use Unicode box-drawing characters. On terminals/JVMs that don't
default to UTF-8 (notably Windows `cmd`), add:

```bash
java -Dstdout.encoding=UTF-8 -cp out com.dpi.app.MultiThreadedDpiMain ...
```

## CLI options (DPI mains)

| Option | Meaning |
|--------|---------|
| `--block-ip <ip>` | Block traffic from a source IP |
| `--block-app <app>` | Block an application (YouTube, Facebook, …) |
| `--block-domain <dom>` | Block a domain (substring match in the simple/MT engines; exact/`*.` wildcard in the enterprise engine) |
| `--lbs <n>` | Number of load-balancer threads (MT / enterprise; default 2) |
| `--fps <n>` | Fast-path threads per LB (MT / enterprise; default 2) |
| `--rules <file>` | Load blocking rules from a file (enterprise engine) |

Generate test data with the existing Python script in the parent folder:
`python3 ../generate_test_pcap.py`.
