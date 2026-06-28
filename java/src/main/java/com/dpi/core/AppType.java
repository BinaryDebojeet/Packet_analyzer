package com.dpi.core;

/**
 * Application classification types.
 *
 * <p>Ported from the C++ {@code enum class AppType} in {@code types.h}. Each
 * constant carries a human-readable display name (the C++ {@code appTypeToString}).
 * The trailing {@code APP_COUNT} sentinel from the C++ enum is intentionally
 * dropped; iterate {@link #values()} instead.
 */
public enum AppType {
    UNKNOWN("Unknown"),
    HTTP("HTTP"),
    HTTPS("HTTPS"),
    DNS("DNS"),
    TLS("TLS"),
    QUIC("QUIC"),
    // Specific applications (detected via SNI)
    GOOGLE("Google"),
    FACEBOOK("Facebook"),
    YOUTUBE("YouTube"),
    TWITTER("Twitter/X"),
    INSTAGRAM("Instagram"),
    NETFLIX("Netflix"),
    AMAZON("Amazon"),
    MICROSOFT("Microsoft"),
    APPLE("Apple"),
    WHATSAPP("WhatsApp"),
    TELEGRAM("Telegram"),
    TIKTOK("TikTok"),
    SPOTIFY("Spotify"),
    ZOOM("Zoom"),
    DISCORD("Discord"),
    GITHUB("GitHub"),
    CLOUDFLARE("Cloudflare");

    private final String displayName;

    AppType(String displayName) {
        this.displayName = displayName;
    }

    /** Human-readable name (equivalent to the C++ {@code appTypeToString}). */
    public String displayName() {
        return displayName;
    }

    /**
     * Look up an {@code AppType} by its display name, or {@code null} if none
     * matches. Mirrors the C++ pattern of scanning {@code appTypeToString}.
     */
    public static AppType fromDisplayName(String name) {
        for (AppType type : values()) {
            if (type.displayName.equals(name)) {
                return type;
            }
        }
        return null;
    }
}
