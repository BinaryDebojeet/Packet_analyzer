# DPI Engine - Deep Packet Inspection System (Java)

This document explains **everything** about this project - from basic networking concepts to the complete code architecture. After reading this, you should understand exactly how packets flow through the system without needing to read the code.

> This is the **Java 17** implementation. The engine, packet parsing, SNI/Host/DNS
> extraction, flow hashing, blocking rules, and report formatting are all pure
> Java with no external dependencies. The full Maven project lives in
> [`java/`](java/) (see also [`java/README.md`](java/README.md)).

---

## Table of Contents

1. [What is DPI?](#1-what-is-dpi)
2. [Networking Background](#2-networking-background)
3. [Project Overview](#3-project-overview)
4. [Project Structure](#4-project-structure)
5. [The Journey of a Packet (Simple Version)](#5-the-journey-of-a-packet-simple-version)
6. [The Journey of a Packet (Multi-threaded Version)](#6-the-journey-of-a-packet-multi-threaded-version)
7. [Deep Dive: Each Component](#7-deep-dive-each-component)
8. [How SNI Extraction Works](#8-how-sni-extraction-works)
9. [How Blocking Works](#9-how-blocking-works)
10. [Building and Running](#10-building-and-running)
11. [Understanding the Output](#11-understanding-the-output)

---

## 1. What is DPI?

**Deep Packet Inspection (DPI)** is a technology used to examine the contents of network packets as they pass through a checkpoint. Unlike simple firewalls that only look at packet headers (source/destination IP), DPI looks *inside* the packet payload.

### Real-World Uses:
- **ISPs**: Throttle or block certain applications (e.g., BitTorrent)
- **Enterprises**: Block social media on office networks
- **Parental Controls**: Block inappropriate websites
- **Security**: Detect malware or intrusion attempts

### What Our DPI Engine Does:
```
User Traffic (PCAP) → [DPI Engine] → Filtered Traffic (PCAP)
                           ↓
                    - Identifies apps (YouTube, Facebook, etc.)
                    - Blocks based on rules
                    - Generates reports
```

---

## 2. Networking Background

### The Network Stack (Layers)

When you visit a website, data travels through multiple "layers":

```
┌─────────────────────────────────────────────────────────┐
│ Layer 7: Application    │ HTTP, TLS, DNS               │
├─────────────────────────────────────────────────────────┤
│ Layer 4: Transport      │ TCP (reliable), UDP (fast)   │
├─────────────────────────────────────────────────────────┤
│ Layer 3: Network        │ IP addresses (routing)       │
├─────────────────────────────────────────────────────────┤
│ Layer 2: Data Link      │ MAC addresses (local network)│
└─────────────────────────────────────────────────────────┘
```

### A Packet's Structure

Every network packet is like a **Russian nesting doll** - headers wrapped inside headers:

```
┌──────────────────────────────────────────────────────────────────┐
│ Ethernet Header (14 bytes)                                       │
│ ┌──────────────────────────────────────────────────────────────┐ │
│ │ IP Header (20 bytes)                                         │ │
│ │ ┌──────────────────────────────────────────────────────────┐ │ │
│ │ │ TCP Header (20 bytes)                                    │ │ │
│ │ │ ┌──────────────────────────────────────────────────────┐ │ │ │
│ │ │ │ Payload (Application Data)                           │ │ │ │
│ │ │ │ e.g., TLS Client Hello with SNI                      │ │ │ │
│ │ │ └──────────────────────────────────────────────────────┘ │ │ │
│ │ └──────────────────────────────────────────────────────────┘ │ │
│ └──────────────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────────┘
```

### The Five-Tuple

A **connection** (or "flow") is uniquely identified by 5 values:

| Field | Example | Purpose |
|-------|---------|---------|
| Source IP | 192.168.1.100 | Who is sending |
| Destination IP | 172.217.14.206 | Where it's going |
| Source Port | 54321 | Sender's application identifier |
| Destination Port | 443 | Service being accessed (443 = HTTPS) |
| Protocol | TCP (6) | TCP or UDP |

**Why is this important?**
- All packets with the same 5-tuple belong to the same connection
- If we block one packet of a connection, we should block all of them
- This is how we "track" conversations between computers

### What is SNI?

**Server Name Indication (SNI)** is part of the TLS/HTTPS handshake. When you visit `https://www.youtube.com`:

1. Your browser sends a "Client Hello" message
2. This message includes the domain name in **plaintext** (not encrypted yet!)
3. The server uses this to know which certificate to send

```
TLS Client Hello:
├── Version: TLS 1.2
├── Random: [32 bytes]
├── Cipher Suites: [list]
└── Extensions:
    └── SNI Extension:
        └── Server Name: "www.youtube.com"  ← We extract THIS!
```

**This is the key to DPI**: Even though HTTPS is encrypted, the domain name is visible in the first packet!

---

## 3. Project Overview

### What This Project Does

```
┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│ Wireshark   │     │ DPI Engine  │     │ Output      │
│ Capture     │ ──► │             │ ──► │ PCAP        │
│ (input.pcap)│     │ - Parse     │     │ (filtered)  │
└─────────────┘     │ - Classify  │     └─────────────┘
                    │ - Block     │
                    │ - Report    │
                    └─────────────┘
```

### Two Versions

| Version | Entry-point class | Use Case |
|---------|-------------------|----------|
| Simple (Single-threaded) | `com.dpi.app.SimpleDpiMain` | Learning, small captures |
| Multi-threaded | `com.dpi.app.MultiThreadedDpiMain` | Production, large captures |

There are also three supporting tools — see [Section 10](#10-building-and-running).

---

## 4. Project Structure

The code is a standard Maven project under `java/`. Packages mirror the
responsibilities of the original design:

```
Packet_analyzer/
├── README.md                  # This file!
├── WINDOWS_SETUP.md           # Step-by-step Windows setup (JDK/Maven)
├── generate_test_pcap.py      # Creates test data
├── test_dpi.pcap              # Sample capture with various traffic
└── java/
    ├── pom.xml                # Maven build (Java 17, runnable jar)
    ├── README.md              # Java-specific quick reference
    └── src/main/java/com/dpi/
        ├── pcap/              # PCAP read/write
        │   ├── PcapReader.java
        │   ├── PcapWriter.java
        │   ├── PcapGlobalHeader.java
        │   ├── PcapPacketHeader.java
        │   └── RawPacket.java
        ├── parser/            # Network protocol parsing
        │   ├── PacketParser.java
        │   ├── ParsedPacket.java
        │   └── ProtocolConstants.java   (TCP flags, protocols, EtherTypes)
        ├── inspect/           # TLS/HTTP/DNS/QUIC inspection
        │   ├── SniExtractor.java
        │   ├── HttpHostExtractor.java
        │   ├── DnsExtractor.java
        │   └── QuicSniExtractor.java
        ├── core/              # Data structures + classification
        │   ├── FiveTuple.java           (flow key + hash)
        │   ├── AppType.java             (enum + display names)
        │   ├── AppClassifier.java       (sniToAppType)
        │   ├── Connection.java
        │   ├── ConnectionState.java
        │   ├── PacketAction.java
        │   ├── PacketJob.java
        │   └── DpiStats.java
        ├── rules/             # Blocking rules (thread-safe)
        │   └── RuleManager.java
        ├── tracker/           # Flow tracking
        │   ├── ConnectionTracker.java
        │   └── GlobalConnectionTable.java
        ├── mt/                # Multi-threaded "enterprise" engine
        │   ├── ThreadSafeQueue.java
        │   ├── LoadBalancer.java
        │   ├── LbManager.java
        │   ├── FastPathProcessor.java
        │   ├── FpManager.java
        │   ├── PacketOutputCallback.java
        │   └── DpiEngine.java
        └── app/               # Entry points (main classes)
            ├── SimpleDpiMain.java          ★ SIMPLE VERSION ★
            ├── MultiThreadedDpiMain.java   ★ MULTI-THREADED VERSION ★
            ├── EngineDpiMain.java          (enterprise DpiEngine front-end)
            ├── PacketAnalyzerMain.java     (per-packet printer)
            └── SimpleSniMain.java          (minimal SNI test)
```

> **Note on byte order:** there is no `platform.h` equivalent. Network
> (big-endian) protocol fields are decoded with explicit shift/mask helpers in
> `PacketParser` (replacing `ntohs`/`ntohl`), and PCAP file endianness is detected
> from the magic number in `PcapReader`.

---

## 5. The Journey of a Packet (Simple Version)

Let's trace a single packet through `SimpleDpiMain`:

### Step 1: Read PCAP File

```java
PcapReader reader = new PcapReader();
reader.open("capture.pcap");
```

**What happens:**
1. Open the file in binary mode
2. Read the 24-byte global header (magic number, version, etc.)
3. Verify it's a valid PCAP file

**PCAP File Format:**
```
┌────────────────────────────┐
│ Global Header (24 bytes)   │  ← Read once at start
├────────────────────────────┤
│ Packet Header (16 bytes)   │  ← Timestamp, length
│ Packet Data (variable)     │  ← Actual network bytes
├────────────────────────────┤
│ Packet Header (16 bytes)   │
│ Packet Data (variable)     │
├────────────────────────────┤
│ ... more packets ...       │
└────────────────────────────┘
```

### Step 2: Read Each Packet

```java
RawPacket raw;
while ((raw = reader.readNextPacket()) != null) {
    // raw.data contains the packet bytes
    // raw.header contains timestamp and length
}
```

**What happens:**
1. Read 16-byte packet header
2. Read N bytes of packet data (N = header.inclLen)
3. Return `null` when no more packets

### Step 3: Parse Protocol Headers

```java
ParsedPacket parsed = new ParsedPacket();
PacketParser.parse(raw, parsed);
```

**What happens (in `PacketParser`):**

```
raw.data bytes:
[0-13]   Ethernet Header
[14-33]  IP Header
[34-53]  TCP Header
[54+]    Payload

After parsing:
parsed.srcMac   = "00:11:22:33:44:55"
parsed.destMac  = "aa:bb:cc:dd:ee:ff"
parsed.srcIp    = "192.168.1.100"
parsed.destIp   = "172.217.14.206"
parsed.srcPort  = 54321
parsed.destPort = 443
parsed.protocol = 6 (TCP)
parsed.hasTcp   = true
```

**Parsing the Ethernet Header (14 bytes):**
```
Bytes 0-5:   Destination MAC
Bytes 6-11:  Source MAC
Bytes 12-13: EtherType (0x0800 = IPv4)
```

**Parsing the IP Header (20+ bytes):**
```
Byte 0:      Version (4 bits) + Header Length (4 bits)
Byte 8:      TTL (Time To Live)
Byte 9:      Protocol (6=TCP, 17=UDP)
Bytes 12-15: Source IP
Bytes 16-19: Destination IP
```

**Parsing the TCP Header (20+ bytes):**
```
Bytes 0-1:   Source Port
Bytes 2-3:   Destination Port
Bytes 4-7:   Sequence Number
Bytes 8-11:  Acknowledgment Number
Byte 12:     Data Offset (header length)
Byte 13:     Flags (SYN, ACK, FIN, etc.)
```

### Step 4: Create Five-Tuple and Look Up Flow

```java
FiveTuple tuple = new FiveTuple(
        FiveTuple.parseIp(parsed.srcIp),
        FiveTuple.parseIp(parsed.destIp),
        parsed.srcPort,
        parsed.destPort,
        parsed.protocol);

Flow flow = flows.computeIfAbsent(tuple, t -> new Flow());  // Get or create
```

**What happens:**
- The flow table is a hash map: `FiveTuple → Flow`
- `FiveTuple` implements `equals`/`hashCode`, so a matching 5-tuple finds the existing flow
- If not present, a new flow is created
- All packets with the same 5-tuple share the same flow

### Step 5: Extract SNI (Deep Packet Inspection)

```java
// For HTTPS traffic (port 443)
if (parsed.destPort == 443 && payloadLen > 5) {
    Optional<String> sni = SniExtractor.extract(raw.data, payloadOffset, payloadLen);
    if (sni.isPresent()) {
        flow.sni = sni.get();                          // "www.youtube.com"
        flow.appType = AppClassifier.sniToAppType(sni.get()); // AppType.YOUTUBE
    }
}
```

**What happens (in `SniExtractor`):**

1. **Check if it's a TLS Client Hello:**
   ```
   Byte 0: Content Type = 0x16 (Handshake) ✓
   Byte 5: Handshake Type = 0x01 (Client Hello) ✓
   ```

2. **Navigate to Extensions:**
   ```
   Skip: Version, Random, Session ID, Cipher Suites, Compression
   ```

3. **Find SNI Extension (type 0x0000):**
   ```
   Extension Type: 0x0000 (SNI)
   Extension Length: N
   SNI List Length: M
   SNI Type: 0x00 (hostname)
   SNI Length: L
   SNI Value: "www.youtube.com"  ← FOUND!
   ```

4. **Map SNI to App Type:**
   ```java
   // In AppClassifier
   if (s.contains("youtube")) {
       return AppType.YOUTUBE;
   }
   ```

### Step 6: Check Blocking Rules

```java
if (rules.isBlocked(tuple.srcIp, flow.appType, flow.sni)) {
    flow.blocked = true;
}
```

**What happens:**
```java
// Check IP blacklist
if (blockedIps.contains(srcIp)) return true;

// Check app blacklist
if (blockedApps.contains(app)) return true;

// Check domain blacklist (substring match)
for (String dom : blockedDomains) {
    if (sni.contains(dom)) return true;
}

return false;
```

### Step 7: Forward or Drop

```java
if (flow.blocked) {
    dropped++;
    // Don't write to output
} else {
    forwarded++;
    // Write packet to output file
    writer.writePacket(raw.header.tsSec, raw.header.tsUsec, raw.data);
}
```

### Step 8: Generate Report

After processing all packets:
```java
// Count apps
appStats.merge(flow.appType, 1L, Long::sum);

// Print report
"YouTube: 150 packets (15%)"
"Facebook: 80 packets (8%)"
...
```

---

## 6. The Journey of a Packet (Multi-threaded Version)

The multi-threaded version (`MultiThreadedDpiMain`) adds **parallelism** for high performance:

### Architecture Overview

```
                    ┌─────────────────┐
                    │  Reader Thread  │
                    │  (reads PCAP)   │
                    └────────┬────────┘
                             │
              ┌──────────────┴──────────────┐
              │      hash(5-tuple) % 2      │
              ▼                             ▼
    ┌─────────────────┐           ┌─────────────────┐
    │  LB0 Thread     │           │  LB1 Thread     │
    │  (Load Balancer)│           │  (Load Balancer)│
    └────────┬────────┘           └────────┬────────┘
             │                             │
      ┌──────┴──────┐               ┌──────┴──────┐
      │hash % 2     │               │hash % 2     │
      ▼             ▼               ▼             ▼
┌──────────┐ ┌──────────┐   ┌──────────┐ ┌──────────┐
│FP0 Thread│ │FP1 Thread│   │FP2 Thread│ │FP3 Thread│
│(Fast Path)│ │(Fast Path)│   │(Fast Path)│ │(Fast Path)│
└─────┬────┘ └─────┬────┘   └─────┬────┘ └─────┬────┘
      │            │              │            │
      └────────────┴──────────────┴────────────┘
                          │
                          ▼
              ┌───────────────────────┐
              │   Output Queue        │
              └───────────┬───────────┘
                          │
                          ▼
              ┌───────────────────────┐
              │  Output Writer Thread │
              │  (writes to PCAP)     │
              └───────────────────────┘
```

### Why This Design?

1. **Load Balancers (LBs):** Distribute work across FPs
2. **Fast Paths (FPs):** Do the actual DPI processing
3. **Consistent Hashing:** Same 5-tuple always goes to same FP

**Why consistent hashing matters:**
```
Connection: 192.168.1.100:54321 → 142.250.185.206:443

Packet 1 (SYN):         hash → FP2
Packet 2 (SYN-ACK):     hash → FP2  (same FP!)
Packet 3 (Client Hello): hash → FP2  (same FP!)
Packet 4 (Data):        hash → FP2  (same FP!)

All packets of this connection go to FP2.
FP2 can track the flow state correctly.
```

`FiveTuple.hash64()` reproduces the original hash-combine exactly, so the flow
distribution is identical to the C++ version.

### Detailed Flow

#### Step 1: Reader Thread

```java
// Main thread reads PCAP
RawPacket raw;
while ((raw = reader.readNextPacket()) != null) {
    Packet pkt = createPacket(raw);

    // Hash to select Load Balancer
    int lbIdx = (int) Long.remainderUnsigned(pkt.tuple.hash64(), lbs.size());

    // Push to LB's queue
    lbs.get(lbIdx).queue().push(pkt);
}
```

#### Step 2: Load Balancer Thread

```java
void run() {
    while (running.get()) {
        // Pop from my input queue (with timeout)
        Optional<Packet> pkt = inputQueue.popWithTimeout(100);
        if (pkt.isEmpty()) continue;

        // Hash to select Fast Path
        int fpIdx = (int) Long.remainderUnsigned(pkt.get().tuple.hash64(), numFps);

        // Push to FP's queue
        fps.get(fpIdx).queue().push(pkt.get());
    }
}
```

#### Step 3: Fast Path Thread

```java
void run() {
    while (running.get()) {
        // Pop from my input queue
        Optional<Packet> pktOpt = inputQueue.popWithTimeout(100);
        if (pktOpt.isEmpty()) continue;
        Packet pkt = pktOpt.get();

        // Look up flow (each FP has its own flow table)
        FlowEntry flow = flows.computeIfAbsent(pkt.tuple, t -> new FlowEntry());

        // Classify (SNI extraction)
        classifyFlow(pkt, flow);

        // Check rules
        if (rules.isBlocked(pkt.tuple.srcIp, flow.appType, flow.sni)) {
            stats.dropped.incrementAndGet();
        } else {
            // Forward: push to output queue
            outputQueue.push(pkt);
        }
    }
}
```

#### Step 4: Output Writer Thread

```java
while (outputRunning.get() || outputQueue.size() > 0) {
    Optional<Packet> pkt = outputQueue.popWithTimeout(50);
    if (pkt.isEmpty()) continue;

    // Write to output file
    writer.writePacket(pkt.get().tsSec, pkt.get().tsUsec, pkt.get().data);
}
```

### Thread-Safe Queue

The magic that makes multi-threading work (`com.dpi.mt.ThreadSafeQueue`):

```java
class ThreadSafeQueue<T> {
    private final Deque<T> queue = new ArrayDeque<>();
    private final ReentrantLock lock = new ReentrantLock();
    private final Condition notEmpty = lock.newCondition();
    private final Condition notFull = lock.newCondition();

    void push(T item) {
        lock.lock();
        try {
            while (queue.size() >= maxSize && !shutdown) notFull.awaitUninterruptibly();
            if (shutdown) return;
            queue.addLast(item);
            notEmpty.signal();          // Wake up a waiting consumer
        } finally { lock.unlock(); }
    }

    Optional<T> pop() {
        lock.lock();
        try {
            while (queue.isEmpty() && !shutdown) notEmpty.awaitUninterruptibly();
            if (queue.isEmpty()) return Optional.empty();
            T item = queue.pollFirst();
            notFull.signal();
            return Optional.of(item);
        } finally { lock.unlock(); }
    }
}
```

**How it works:**
- `push()`: Producer adds item, signals waiting consumers
- `pop()`: Consumer waits until item available, then takes it
- `ReentrantLock`: Only one thread can access at a time
- `Condition`: Efficient waiting (no busy-loop) — the Java equivalent of a C++ condition variable

---

## 7. Deep Dive: Each Component

### `pcap/` — PcapReader, PcapWriter

**Purpose:** Read and write network captures saved by Wireshark.

**Key structures:**
```java
class PcapGlobalHeader {
    long magicNumber;   // 0xa1b2c3d4 identifies PCAP
    int  versionMajor;  // Usually 2
    int  versionMinor;  // Usually 4
    long snapLen;       // Max packet size captured
    long network;       // 1 = Ethernet
}

class PcapPacketHeader {
    long tsSec;         // Timestamp (seconds)
    long tsUsec;        // Timestamp (microseconds)
    long inclLen;       // Bytes saved in file
    long origLen;       // Original packet size
}
```

**Key methods:**
- `PcapReader.open(filename)`: Open PCAP, validate header, detect endianness
- `PcapReader.readNextPacket()`: Read next packet, or `null` at end of file
- `PcapWriter.writeGlobalHeader(...)` / `writePacket(...)`: Emit a filtered capture
- Both implement `AutoCloseable` for try-with-resources

### `parser/` — PacketParser

**Purpose:** Extract protocol fields from raw bytes.

**Key method:**
```java
boolean ok = PacketParser.parse(raw, parsed);
// parseEthernet(...)  Extract MACs, EtherType
// parseIPv4(...)      Extract IPs, protocol, TTL
// parseTcp(...)       Extract ports, flags, seq numbers
//   OR
// parseUdp(...)       Extract ports
```

**Important concept — Network Byte Order:** Network protocols use big-endian
(most significant byte first). Java reads bytes explicitly and assembles them,
which is portable across every platform:
```java
// 16-bit big-endian (replaces C++ ntohs)
int port = ((data[off] & 0xFF) << 8) | (data[off + 1] & 0xFF);

// 32-bit big-endian (replaces C++ ntohl)
long seq = ((long)(data[off] & 0xFF) << 24) | ((data[off+1] & 0xFF) << 16)
         | ((data[off+2] & 0xFF) << 8) | (data[off+3] & 0xFF);
```

### `inspect/` — SniExtractor, HttpHostExtractor, DnsExtractor, QuicSniExtractor

**Purpose:** Extract domain names from TLS, HTTP, DNS, and (best-effort) QUIC.

**For TLS (HTTPS):**
```java
Optional<String> sni = SniExtractor.extract(byte[] buf, int off, int len);
// 1. Verify TLS record header
// 2. Verify Client Hello handshake
// 3. Skip to extensions
// 4. Find SNI extension (type 0x0000)
// 5. Extract hostname string
```

**For HTTP:**
```java
Optional<String> host = HttpHostExtractor.extract(byte[] buf, int off, int len);
// 1. Verify HTTP request (GET, POST, etc.)
// 2. Search for "Host: " header (case-insensitive)
// 3. Extract value until newline, strip any port
```

Each extractor takes `(byte[] buf, int off, int len)` and returns
`Optional<String>` — replacing the C++ `(const uint8_t* payload, size_t length)`
pointer/length pair and `std::optional`.

### `core/` — FiveTuple, AppType, Connection, AppClassifier

**Purpose:** Define data structures used throughout.

**FiveTuple:**
```java
final class FiveTuple {
    final int srcIp;    // low byte = first octet (matches parseIp)
    final int dstIp;
    final int srcPort;  // unsigned 16-bit
    final int dstPort;
    final int protocol; // unsigned 8-bit

    long hash64();      // consistent hash for LB/FP selection
    boolean equals(Object o);
    int hashCode();
}
```

**AppType:**
```java
enum AppType {
    UNKNOWN, HTTP, HTTPS, DNS, TLS, QUIC,
    GOOGLE, FACEBOOK, YOUTUBE, TWITTER, INSTAGRAM, NETFLIX, AMAZON,
    MICROSOFT, APPLE, WHATSAPP, TELEGRAM, TIKTOK, SPOTIFY, ZOOM,
    DISCORD, GITHUB, CLOUDFLARE;
    String displayName();   // e.g. AppType.YOUTUBE.displayName() == "YouTube"
}
```

**AppClassifier.sniToAppType:**
```java
static AppType sniToAppType(String sni) {
    String s = sni.toLowerCase(Locale.ROOT);
    if (s.contains("youtube"))  return AppType.YOUTUBE;
    if (s.contains("facebook")) return AppType.FACEBOOK;
    // ... more patterns, then fall back to HTTPS if an SNI was present
}
```

---

## 8. How SNI Extraction Works

### The TLS Handshake

When you visit `https://www.youtube.com`:

```
┌──────────┐                              ┌──────────┐
│  Browser │                              │  Server  │
└────┬─────┘                              └────┬─────┘
     │                                         │
     │ ──── Client Hello ─────────────────────►│
     │      (includes SNI: www.youtube.com)    │
     │                                         │
     │ ◄─── Server Hello ───────────────────── │
     │      (includes certificate)             │
     │                                         │
     │ ──── Key Exchange ─────────────────────►│
     │                                         │
     │ ◄═══ Encrypted Data ══════════════════► │
     │      (from here on, everything is       │
     │       encrypted - we can't see it)      │
```

**We can only extract SNI from the Client Hello!**

### TLS Client Hello Structure

```
Byte 0:     Content Type = 0x16 (Handshake)
Bytes 1-2:  Version = 0x0301 (TLS 1.0)
Bytes 3-4:  Record Length

-- Handshake Layer --
Byte 5:     Handshake Type = 0x01 (Client Hello)
Bytes 6-8:  Handshake Length

-- Client Hello Body --
Bytes 9-10:  Client Version
Bytes 11-42: Random (32 bytes)
Byte 43:     Session ID Length (N)
Bytes 44 to 44+N: Session ID
... Cipher Suites ...
... Compression Methods ...

-- Extensions --
Bytes X-X+1: Extensions Length
For each extension:
    Bytes: Extension Type (2)
    Bytes: Extension Length (2)
    Bytes: Extension Data

-- SNI Extension (Type 0x0000) --
Extension Type: 0x0000
Extension Length: L
  SNI List Length: M
  SNI Type: 0x00 (hostname)
  SNI Length: K
  SNI Value: "www.youtube.com" ← THE GOAL!
```

### Our Extraction Code (Simplified)

```java
static Optional<String> extract(byte[] buf, int off, int len) {
    // Check TLS record header
    if ((buf[off] & 0xFF) != 0x16) return Optional.empty();      // Not handshake
    if ((buf[off + 5] & 0xFF) != 0x01) return Optional.empty();  // Not Client Hello

    int offset = 43;  // Skip to session ID

    // Skip Session ID
    int sessionLen = buf[off + offset] & 0xFF;
    offset += 1 + sessionLen;

    // Skip Cipher Suites
    int cipherLen = readUint16BE(buf, off + offset);
    offset += 2 + cipherLen;

    // Skip Compression Methods
    int compLen = buf[off + offset] & 0xFF;
    offset += 1 + compLen;

    // Read Extensions Length
    int extLen = readUint16BE(buf, off + offset);
    offset += 2;

    // Search for SNI extension
    int extEnd = offset + extLen;
    while (offset + 4 <= extEnd) {
        int extType = readUint16BE(buf, off + offset);
        int extDataLen = readUint16BE(buf, off + offset + 2);
        offset += 4;

        if (extType == 0x0000) {  // SNI!
            int sniLen = readUint16BE(buf, off + offset + 3);
            return Optional.of(new String(buf, off + offset + 5, sniLen, US_ASCII));
        }

        offset += extDataLen;
    }

    return Optional.empty();  // SNI not found
}
```

---

## 9. How Blocking Works

### Rule Types

| Rule Type | Example | What it Blocks |
|-----------|---------|----------------|
| IP | `192.168.1.50` | All traffic from this source |
| App | `YouTube` | All YouTube connections |
| Domain | `tiktok` | Any SNI containing "tiktok" |

### The Blocking Flow

```
Packet arrives
      │
      ▼
┌─────────────────────────────────┐
│ Is source IP in blocked list?  │──Yes──► DROP
└───────────────┬─────────────────┘
                │No
                ▼
┌─────────────────────────────────┐
│ Is app type in blocked list?   │──Yes──► DROP
└───────────────┬─────────────────┘
                │No
                ▼
┌─────────────────────────────────┐
│ Does SNI match blocked domain? │──Yes──► DROP
└───────────────┬─────────────────┘
                │No
                ▼
            FORWARD
```

### Flow-Based Blocking

**Important:** We block at the *flow* level, not packet level.

```
Connection to YouTube:
  Packet 1 (SYN)           → No SNI yet, FORWARD
  Packet 2 (SYN-ACK)       → No SNI yet, FORWARD
  Packet 3 (ACK)           → No SNI yet, FORWARD
  Packet 4 (Client Hello)  → SNI: www.youtube.com
                           → App: YOUTUBE (blocked!)
                           → Mark flow as BLOCKED
                           → DROP this packet
  Packet 5 (Data)          → Flow is BLOCKED → DROP
  Packet 6 (Data)          → Flow is BLOCKED → DROP
  ...all subsequent packets → DROP
```

**Why this approach?**
- We can't identify the app until we see the Client Hello
- Once identified, we block all future packets of that flow
- The connection will fail/timeout on the client

> The simple and multi-threaded engines (`SimpleDpiMain`, `MultiThreadedDpiMain`)
> use **substring** domain matching. The enterprise `DpiEngine` / `RuleManager`
> additionally supports `*.example.com` wildcard patterns and exact matches.

---

## 10. Building and Running

### Prerequisites

- **JDK 17 or newer** (`java`, `javac` on your PATH). The project is tested with JDK 26.
- **Maven** (optional — only if you want `mvn` builds and the runnable jar).
- No external libraries needed!

Windows users: see [`WINDOWS_SETUP.md`](WINDOWS_SETUP.md) for step-by-step JDK/Maven setup.

### Build

**With Maven:**
```bash
cd java
mvn package          # produces target/dpi-engine.jar (main = MultiThreadedDpiMain)
```

**Without Maven (plain JDK):**
```bash
cd java
find src -name '*.java' > sources.txt
javac -d out @sources.txt
```

### Running

The default jar runs the multi-threaded engine:
```bash
java -jar java/target/dpi-engine.jar test_dpi.pcap output.pcap
```

Or run any entry point by class (using the `out` directory from the javac build,
`java/target/classes`, or the jar on the classpath):

```bash
# Multi-threaded DPI  (★)
java -cp java/out com.dpi.app.MultiThreadedDpiMain test_dpi.pcap output.pcap

# Simple single-threaded DPI  (★)
java -cp java/out com.dpi.app.SimpleDpiMain test_dpi.pcap output.pcap

# Enterprise DpiEngine front-end (wildcard domains, rules files)
java -cp java/out com.dpi.app.EngineDpiMain test_dpi.pcap output.pcap

# Print a summary of each packet
java -cp java/out com.dpi.app.PacketAnalyzerMain test_dpi.pcap 10

# Minimal SNI extraction test
java -cp java/out com.dpi.app.SimpleSniMain test_dpi.pcap
```

**With blocking:**
```bash
java -cp java/out com.dpi.app.MultiThreadedDpiMain test_dpi.pcap output.pcap \
    --block-app YouTube \
    --block-app TikTok \
    --block-ip 192.168.1.50 \
    --block-domain facebook
```

**Configure threads (multi-threaded / enterprise only):**
```bash
java -cp java/out com.dpi.app.MultiThreadedDpiMain input.pcap output.pcap --lbs 4 --fps 4
# Creates 4 LB threads × 4 FP threads = 16 processing threads
```

### Console encoding (Unicode box characters)

The reports use Unicode box-drawing characters. On JVMs/terminals that don't
default to UTF-8 (notably Windows `cmd`/PowerShell), add `-Dstdout.encoding=UTF-8`:
```bash
java -Dstdout.encoding=UTF-8 -cp java/out com.dpi.app.MultiThreadedDpiMain test_dpi.pcap output.pcap
```

### Creating Test Data

```bash
python3 generate_test_pcap.py
# Creates test_dpi.pcap with sample traffic
```

---

## 11. Understanding the Output

### Sample Output

```
╔══════════════════════════════════════════════════════════════╗
║              DPI ENGINE v2.0 (Multi-threaded)                 ║
╠══════════════════════════════════════════════════════════════╣
║ Load Balancers:  2    FPs per LB:  2    Total FPs:  4        ║
╚══════════════════════════════════════════════════════════════╝

[Rules] Blocked app: YouTube
[Rules] Blocked IP: 192.168.1.50

[Reader] Processing packets...
[Reader] Done reading 77 packets

╔══════════════════════════════════════════════════════════════╗
║                      PROCESSING REPORT                        ║
╠══════════════════════════════════════════════════════════════╣
║ Total Packets:                77                              ║
║ Total Bytes:                5738                              ║
║ TCP Packets:                  73                              ║
║ UDP Packets:                   4                              ║
╠══════════════════════════════════════════════════════════════╣
║ Forwarded:                    69                              ║
║ Dropped:                       8                              ║
╠══════════════════════════════════════════════════════════════╣
║ THREAD STATISTICS                                             ║
║   LB0 dispatched:             53                              ║
║   LB1 dispatched:             24                              ║
║   FP0 processed:              53                              ║
║   FP1 processed:               0                              ║
║   FP2 processed:               0                              ║
║   FP3 processed:              24                              ║
╠══════════════════════════════════════════════════════════════╣
║                   APPLICATION BREAKDOWN                       ║
╠══════════════════════════════════════════════════════════════╣
║ HTTPS                39  50.6% ##########                     ║
║ Unknown              16  20.8% ####                           ║
║ YouTube               4   5.2% # (BLOCKED)                    ║
║ DNS                   4   5.2% #                              ║
║ Facebook              3   3.9%                                ║
║ ...                                                           ║
╚══════════════════════════════════════════════════════════════╝

[Detected Domains/SNIs]
  - www.youtube.com -> YouTube
  - www.facebook.com -> Facebook
  - www.google.com -> Google
  - github.com -> GitHub
  ...
```

### What Each Section Means

| Section | Meaning |
|---------|---------|
| Configuration | Number of threads created |
| Rules | Which blocking rules are active |
| Total Packets | Packets read from input file |
| Forwarded | Packets written to output file |
| Dropped | Packets blocked (not written) |
| Thread Statistics | Work distribution across threads |
| Application Breakdown | Traffic classification results |
| Detected SNIs | Actual domain names found |

---

## 12. Extending the Project

### Ideas for Improvement

1. **Add More App Signatures**
   ```java
   // In AppClassifier.sniToAppType
   if (s.contains("twitch")) return AppType.TWITCH;
   ```

2. **Add Bandwidth Throttling**
   ```java
   // Instead of DROP, delay packets
   if (shouldThrottle(flow)) {
       Thread.sleep(10);
   }
   ```

3. **Add Live Statistics Dashboard**
   ```java
   // Separate thread printing stats every second
   void statsThread() {
       while (running) {
           printStats();
           Thread.sleep(1000);
       }
   }
   ```

4. **Add QUIC/HTTP3 Support**
   - QUIC uses UDP on port 443
   - SNI is in the Initial packet (encrypted differently)
   - `QuicSniExtractor` is a best-effort starting point

5. **Add Persistent Rules**
   - `RuleManager.saveRules(...)` / `loadRules(...)` already persist rules to a file
   - Wire them into a startup flag

---

## Summary

This DPI engine demonstrates:

1. **Network Protocol Parsing** - Understanding packet structure
2. **Deep Packet Inspection** - Looking inside encrypted connections
3. **Flow Tracking** - Managing stateful connections
4. **Multi-threaded Architecture** - Scaling with thread pools (`Thread`, `ReentrantLock`, `Condition`, atomics)
5. **Producer-Consumer Pattern** - Thread-safe queues

The key insight is that even HTTPS traffic leaks the destination domain in the TLS handshake, allowing network operators to identify and control application usage.

---

## Questions?

If you have questions about any part of this project, the code is well-commented and follows the same flow described in this document. Start with the simple version (`com.dpi.app.SimpleDpiMain`) to understand the concepts, then move to the multi-threaded version (`com.dpi.app.MultiThreadedDpiMain`) to see how parallelism is added.

Happy learning! 🚀
