package com.dpi.pcap;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Paths;

/**
 * Reads PCAP capture files. Faithful port of the C++ {@code PcapReader}.
 *
 * <p>The magic number determines byte order: {@code 0xa1b2c3d4} means the file is
 * in the writer's native order (read as little-endian here), while
 * {@code 0xd4c3b2a1} means the opposite endianness. All multi-byte header fields
 * are decoded using the detected order; the packet payload bytes are copied
 * verbatim (the parser decodes network/big-endian fields itself).
 *
 * <p>Implements {@link AutoCloseable} so it can be used in try-with-resources,
 * replacing the C++ RAII destructor.
 */
public class PcapReader implements AutoCloseable {
    private static final long PCAP_MAGIC_NATIVE = 0xa1b2c3d4L;
    private static final long PCAP_MAGIC_SWAPPED = 0xd4c3b2a1L;

    private InputStream in;
    private final PcapGlobalHeader globalHeader = new PcapGlobalHeader();
    private ByteOrder order = ByteOrder.LITTLE_ENDIAN;
    private boolean needsByteSwap = false;

    /** Open a PCAP file and validate/parse its global header. Returns false on failure. */
    public boolean open(String filename) {
        close();
        try {
            in = new BufferedInputStream(Files.newInputStream(Paths.get(filename)));
        } catch (IOException e) {
            System.err.println("Error: Could not open file: " + filename);
            return false;
        }

        byte[] hdr = new byte[24];
        if (!readFully(hdr)) {
            System.err.println("Error: Could not read PCAP global header");
            close();
            return false;
        }

        // Magic number determines endianness. Read it both ways to classify.
        long magicLe = ByteBuffer.wrap(hdr, 0, 4).order(ByteOrder.LITTLE_ENDIAN).getInt() & 0xFFFFFFFFL;
        if (magicLe == PCAP_MAGIC_NATIVE) {
            order = ByteOrder.LITTLE_ENDIAN;
            needsByteSwap = false;
        } else if (magicLe == PCAP_MAGIC_SWAPPED) {
            order = ByteOrder.BIG_ENDIAN;
            needsByteSwap = true;
        } else {
            System.err.println("Error: Invalid PCAP magic number: 0x" + Long.toHexString(magicLe));
            close();
            return false;
        }

        ByteBuffer bb = ByteBuffer.wrap(hdr).order(order);
        globalHeader.magicNumber = bb.getInt() & 0xFFFFFFFFL;
        globalHeader.versionMajor = bb.getShort() & 0xFFFF;
        globalHeader.versionMinor = bb.getShort() & 0xFFFF;
        globalHeader.thisZone = bb.getInt();
        globalHeader.sigFigs = bb.getInt() & 0xFFFFFFFFL;
        globalHeader.snapLen = bb.getInt() & 0xFFFFFFFFL;
        globalHeader.network = bb.getInt() & 0xFFFFFFFFL;

        System.out.println("Opened PCAP file: " + filename);
        System.out.println("  Version: " + globalHeader.versionMajor + "." + globalHeader.versionMinor);
        System.out.println("  Snaplen: " + globalHeader.snapLen + " bytes");
        System.out.println("  Link type: " + globalHeader.network
                + (globalHeader.network == 1 ? " (Ethernet)" : ""));
        return true;
    }

    /**
     * Read the next packet, or {@code null} at end of file / on error. Replaces the
     * C++ {@code bool readNextPacket(RawPacket&)} out-parameter idiom.
     */
    public RawPacket readNextPacket() {
        if (in == null) {
            return null;
        }

        byte[] hdr = new byte[16];
        if (!readFully(hdr)) {
            return null;  // end of file or error
        }

        ByteBuffer bb = ByteBuffer.wrap(hdr).order(order);
        RawPacket packet = new RawPacket();
        packet.header.tsSec = bb.getInt() & 0xFFFFFFFFL;
        packet.header.tsUsec = bb.getInt() & 0xFFFFFFFFL;
        packet.header.inclLen = bb.getInt() & 0xFFFFFFFFL;
        packet.header.origLen = bb.getInt() & 0xFFFFFFFFL;

        if (packet.header.inclLen > globalHeader.snapLen || packet.header.inclLen > 65535) {
            System.err.println("Error: Invalid packet length: " + packet.header.inclLen);
            return null;
        }

        packet.data = new byte[(int) packet.header.inclLen];
        if (!readFully(packet.data)) {
            System.err.println("Error: Could not read packet data");
            return null;
        }
        return packet;
    }

    public PcapGlobalHeader getGlobalHeader() {
        return globalHeader;
    }

    public boolean isOpen() {
        return in != null;
    }

    public boolean needsByteSwap() {
        return needsByteSwap;
    }

    @Override
    public void close() {
        if (in != null) {
            try {
                in.close();
            } catch (IOException ignored) {
                // matching the C++ best-effort close
            }
            in = null;
        }
        needsByteSwap = false;
    }

    /** Read exactly {@code buf.length} bytes; returns false if EOF reached first. */
    private boolean readFully(byte[] buf) {
        int off = 0;
        try {
            while (off < buf.length) {
                int n = in.read(buf, off, buf.length - off);
                if (n < 0) {
                    return false;
                }
                off += n;
            }
        } catch (IOException e) {
            return false;
        }
        return true;
    }
}
