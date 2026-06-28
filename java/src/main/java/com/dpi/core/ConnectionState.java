package com.dpi.core;

/** Lifecycle state of a tracked connection. Ported from C++ {@code enum class ConnectionState}. */
public enum ConnectionState {
    NEW,
    ESTABLISHED,
    CLASSIFIED,
    BLOCKED,
    CLOSED
}
