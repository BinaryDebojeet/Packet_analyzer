package com.dpi.core;

/** What to do with a packet after inspection. Ported from C++ {@code enum class PacketAction}. */
public enum PacketAction {
    FORWARD,   // Send to internet
    DROP,      // Block/drop the packet
    INSPECT,   // Needs further inspection
    LOG_ONLY   // Forward but log
}
