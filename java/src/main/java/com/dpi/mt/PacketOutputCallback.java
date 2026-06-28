package com.dpi.mt;

import com.dpi.core.PacketAction;
import com.dpi.core.PacketJob;

/**
 * Callback invoked by a fast path when a packet has been processed. Replaces the
 * C++ {@code using PacketOutputCallback = std::function<void(const PacketJob&, PacketAction)>}.
 */
@FunctionalInterface
public interface PacketOutputCallback {
    void onPacket(PacketJob job, PacketAction action);
}
