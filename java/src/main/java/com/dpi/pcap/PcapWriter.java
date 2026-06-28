package com.dpi.pcap;

import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Paths;

/**
 * Writes PCAP capture files. Centralizes the inline output logic that the C++
 * mains performed by {@code ofstream::write(reinterpret_cast<char*>(...))}.
 *
 * <p>Output is always written in little-endian (host) order with a reconstructed
 * native-magic global header, so the file is internally consistent regardless of
 * the input file's byte order — matching the behavior of the C++ engine, which
 * wrote out its in-memory (host-order) header structs.
 */
public class PcapWriter implements AutoCloseable {
    private OutputStream out;

    public boolean open(String filename) {
        try {
            out = new BufferedOutputStream(Files.newOutputStream(Paths.get(filename)));
            return true;
        } catch (IOException e) {
            System.err.println("Error: Cannot open output file: " + filename);
            return false;
        }
    }

    public boolean isOpen() {
        return out != null;
    }

    /** Write the 24-byte global header, derived from the input capture's header. */
    public void writeGlobalHeader(PcapGlobalHeader header) throws IOException {
        ByteBuffer bb = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN);
        bb.putInt(0xa1b2c3d4);
        bb.putShort((short) header.versionMajor);
        bb.putShort((short) header.versionMinor);
        bb.putInt(header.thisZone);
        bb.putInt((int) header.sigFigs);
        bb.putInt((int) header.snapLen);
        bb.putInt((int) header.network);
        out.write(bb.array());
    }

    /** Write one packet: 16-byte record header followed by its bytes. */
    public void writePacket(long tsSec, long tsUsec, byte[] data) throws IOException {
        ByteBuffer bb = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
        bb.putInt((int) tsSec);
        bb.putInt((int) tsUsec);
        bb.putInt(data.length);   // incl_len
        bb.putInt(data.length);   // orig_len
        out.write(bb.array());
        out.write(data);
    }

    @Override
    public void close() {
        if (out != null) {
            try {
                out.flush();
                out.close();
            } catch (IOException ignored) {
                // best-effort close
            }
            out = null;
        }
    }
}
