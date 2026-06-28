package com.dpi.core;

import java.util.Locale;

/**
 * Maps an SNI / Host / domain string to an {@link AppType}. Faithful port of the
 * C++ {@code sniToAppType} in {@code types.cpp} — same patterns, same order, same
 * fall-through to {@link AppType#HTTPS} when an SNI is present but unrecognized.
 */
public final class AppClassifier {
    private AppClassifier() {
    }

    public static AppType sniToAppType(String sni) {
        if (sni == null || sni.isEmpty()) {
            return AppType.UNKNOWN;
        }

        String s = sni.toLowerCase(Locale.ROOT);
        // Strip a single trailing dot (fully-qualified DNS names) so boundary
        // matching behaves the same for "x.com" and "x.com.".
        if (s.endsWith(".")) {
            s = s.substring(0, s.length() - 1);
        }

        // Google (incl. infrastructure CDNs)
        if (s.contains("google") || s.contains("gstatic") || s.contains("googleapis")
                || s.contains("ggpht") || s.contains("gvt1")) {
            return AppType.GOOGLE;
        }

        // YouTube
        if (s.contains("youtube") || s.contains("ytimg") || hostMatches(s, "youtu.be")
                || s.contains("yt3.ggpht")) {
            return AppType.YOUTUBE;
        }

        // Facebook/Meta
        if (s.contains("facebook") || s.contains("fbcdn") || hostMatches(s, "fb.com")
                || s.contains("fbsbx") || hostMatches(s, "meta.com")) {
            return AppType.FACEBOOK;
        }

        // Instagram (owned by Meta)
        if (s.contains("instagram") || s.contains("cdninstagram")) {
            return AppType.INSTAGRAM;
        }

        // WhatsApp (owned by Meta)
        if (s.contains("whatsapp") || hostMatches(s, "wa.me")) {
            return AppType.WHATSAPP;
        }

        // Twitter/X
        if (s.contains("twitter") || s.contains("twimg") || hostMatches(s, "x.com")
                || hostMatches(s, "t.co")) {
            return AppType.TWITTER;
        }

        // Netflix
        if (s.contains("netflix") || s.contains("nflxvideo") || s.contains("nflximg")) {
            return AppType.NETFLIX;
        }

        // Amazon
        if (s.contains("amazon") || s.contains("amazonaws") || s.contains("cloudfront")
                || s.contains("aws")) {
            return AppType.AMAZON;
        }

        // Microsoft
        if (s.contains("microsoft") || s.contains("msn.com") || s.contains("office")
                || s.contains("azure") || s.contains("live.com") || s.contains("outlook")
                || s.contains("bing")) {
            return AppType.MICROSOFT;
        }

        // Apple
        if (s.contains("apple") || s.contains("icloud") || s.contains("mzstatic")
                || s.contains("itunes")) {
            return AppType.APPLE;
        }

        // Telegram
        if (s.contains("telegram") || hostMatches(s, "t.me")) {
            return AppType.TELEGRAM;
        }

        // TikTok
        if (s.contains("tiktok") || s.contains("tiktokcdn") || s.contains("musical.ly")
                || s.contains("bytedance")) {
            return AppType.TIKTOK;
        }

        // Spotify
        if (s.contains("spotify") || hostMatches(s, "scdn.co")) {
            return AppType.SPOTIFY;
        }

        // Zoom
        if (s.contains("zoom")) {
            return AppType.ZOOM;
        }

        // Discord
        if (s.contains("discord") || s.contains("discordapp")) {
            return AppType.DISCORD;
        }

        // GitHub
        if (s.contains("github") || s.contains("githubusercontent")) {
            return AppType.GITHUB;
        }

        // Cloudflare
        if (s.contains("cloudflare") || s.contains("cf-")) {
            return AppType.CLOUDFLARE;
        }

        // SNI present but unrecognized -> generic HTTPS
        return AppType.HTTPS;
    }

    /**
     * Matches {@code domain} against {@code host} at a DNS label boundary: true
     * when the host equals the domain or is a subdomain of it. Unlike a plain
     * substring check this won't let a short registrable domain (e.g. "x.com")
     * match inside an unrelated host (e.g. "netflix.com").
     */
    private static boolean hostMatches(String host, String domain) {
        return host.equals(domain) || host.endsWith("." + domain);
    }
}
