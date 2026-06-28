package com.dpi.rules;

import com.dpi.core.AppType;
import com.dpi.core.FiveTuple;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.locks.ReadWriteLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * Thread-safe blocking/filtering rules. Faithful port of the C++ {@code RuleManager}.
 *
 * <p>Each category (IPs, apps, domains, ports) is guarded by its own
 * {@link ReadWriteLock}, replacing the C++ {@code std::shared_mutex} so that many
 * fast-path threads can read concurrently while updates take the write lock.
 */
public class RuleManager {

    /** Reason a packet/connection was blocked. Ported from C++ {@code BlockReason}. */
    public static final class BlockReason {
        public enum Type { IP, APP, DOMAIN, PORT }

        public final Type type;
        public final String detail;

        public BlockReason(Type type, String detail) {
            this.type = type;
            this.detail = detail;
        }
    }

    /** Aggregate rule counts. Ported from C++ {@code RuleStats}. */
    public static final class RuleStats {
        public long blockedIps;
        public long blockedApps;
        public long blockedDomains;
        public long blockedPorts;
    }

    private final ReadWriteLock ipLock = new ReentrantReadWriteLock();
    private final Set<Integer> blockedIps = new HashSet<>();

    private final ReadWriteLock appLock = new ReentrantReadWriteLock();
    private final Set<AppType> blockedApps = new HashSet<>();

    private final ReadWriteLock domainLock = new ReentrantReadWriteLock();
    private final Set<String> blockedDomains = new HashSet<>();
    private final List<String> domainPatterns = new ArrayList<>();  // wildcard matching

    private final ReadWriteLock portLock = new ReentrantReadWriteLock();
    private final Set<Integer> blockedPorts = new HashSet<>();

    // ---- IP blocking ----

    public void blockIP(int ip) {
        ipLock.writeLock().lock();
        try {
            blockedIps.add(ip);
        } finally {
            ipLock.writeLock().unlock();
        }
        System.out.println("[RuleManager] Blocked IP: " + ipToString(ip));
    }

    public void blockIP(String ip) {
        blockIP(FiveTuple.parseIp(ip));
    }

    public void unblockIP(int ip) {
        ipLock.writeLock().lock();
        try {
            blockedIps.remove(ip);
        } finally {
            ipLock.writeLock().unlock();
        }
        System.out.println("[RuleManager] Unblocked IP: " + ipToString(ip));
    }

    public void unblockIP(String ip) {
        unblockIP(FiveTuple.parseIp(ip));
    }

    public boolean isIPBlocked(int ip) {
        ipLock.readLock().lock();
        try {
            return blockedIps.contains(ip);
        } finally {
            ipLock.readLock().unlock();
        }
    }

    public List<String> getBlockedIPs() {
        ipLock.readLock().lock();
        try {
            List<String> result = new ArrayList<>();
            for (int ip : blockedIps) {
                result.add(ipToString(ip));
            }
            return result;
        } finally {
            ipLock.readLock().unlock();
        }
    }

    // ---- Application blocking ----

    public void blockApp(AppType app) {
        appLock.writeLock().lock();
        try {
            blockedApps.add(app);
        } finally {
            appLock.writeLock().unlock();
        }
        System.out.println("[RuleManager] Blocked app: " + app.displayName());
    }

    public void unblockApp(AppType app) {
        appLock.writeLock().lock();
        try {
            blockedApps.remove(app);
        } finally {
            appLock.writeLock().unlock();
        }
        System.out.println("[RuleManager] Unblocked app: " + app.displayName());
    }

    public boolean isAppBlocked(AppType app) {
        appLock.readLock().lock();
        try {
            return blockedApps.contains(app);
        } finally {
            appLock.readLock().unlock();
        }
    }

    public List<AppType> getBlockedApps() {
        appLock.readLock().lock();
        try {
            return new ArrayList<>(blockedApps);
        } finally {
            appLock.readLock().unlock();
        }
    }

    // ---- Domain blocking ----

    public void blockDomain(String domain) {
        domainLock.writeLock().lock();
        try {
            if (domain.indexOf('*') >= 0) {
                domainPatterns.add(domain);
            } else {
                blockedDomains.add(domain);
            }
        } finally {
            domainLock.writeLock().unlock();
        }
        System.out.println("[RuleManager] Blocked domain: " + domain);
    }

    public void unblockDomain(String domain) {
        domainLock.writeLock().lock();
        try {
            if (domain.indexOf('*') >= 0) {
                domainPatterns.remove(domain);
            } else {
                blockedDomains.remove(domain);
            }
        } finally {
            domainLock.writeLock().unlock();
        }
        System.out.println("[RuleManager] Unblocked domain: " + domain);
    }

    public boolean isDomainBlocked(String domain) {
        domainLock.readLock().lock();
        try {
            if (blockedDomains.contains(domain)) {
                return true;
            }
            String lowerDomain = domain.toLowerCase(Locale.ROOT);
            for (String pattern : domainPatterns) {
                if (domainMatchesPattern(lowerDomain, pattern.toLowerCase(Locale.ROOT))) {
                    return true;
                }
            }
            return false;
        } finally {
            domainLock.readLock().unlock();
        }
    }

    public List<String> getBlockedDomains() {
        domainLock.readLock().lock();
        try {
            List<String> result = new ArrayList<>(blockedDomains);
            result.addAll(domainPatterns);
            return result;
        } finally {
            domainLock.readLock().unlock();
        }
    }

    /** Matches {@code *.example.com} style patterns. Ported from C++ {@code domainMatchesPattern}. */
    private static boolean domainMatchesPattern(String domain, String pattern) {
        if (pattern.length() >= 2 && pattern.charAt(0) == '*' && pattern.charAt(1) == '.') {
            String suffix = pattern.substring(1);  // ".example.com"
            if (domain.endsWith(suffix)) {
                return true;
            }
            return domain.equals(pattern.substring(2));  // bare domain match
        }
        return false;
    }

    // ---- Port blocking ----

    public void blockPort(int port) {
        portLock.writeLock().lock();
        try {
            blockedPorts.add(port & 0xFFFF);
        } finally {
            portLock.writeLock().unlock();
        }
        System.out.println("[RuleManager] Blocked port: " + (port & 0xFFFF));
    }

    public void unblockPort(int port) {
        portLock.writeLock().lock();
        try {
            blockedPorts.remove(port & 0xFFFF);
        } finally {
            portLock.writeLock().unlock();
        }
    }

    public boolean isPortBlocked(int port) {
        portLock.readLock().lock();
        try {
            return blockedPorts.contains(port & 0xFFFF);
        } finally {
            portLock.readLock().unlock();
        }
    }

    // ---- Combined check ----

    /** Decide whether a connection should be blocked, returning the matching reason. */
    public Optional<BlockReason> shouldBlock(int srcIp, int dstPort, AppType app, String domain) {
        if (isIPBlocked(srcIp)) {
            return Optional.of(new BlockReason(BlockReason.Type.IP, ipToString(srcIp)));
        }
        if (isPortBlocked(dstPort)) {
            return Optional.of(new BlockReason(BlockReason.Type.PORT, Integer.toString(dstPort & 0xFFFF)));
        }
        if (isAppBlocked(app)) {
            return Optional.of(new BlockReason(BlockReason.Type.APP, app.displayName()));
        }
        if (domain != null && !domain.isEmpty() && isDomainBlocked(domain)) {
            return Optional.of(new BlockReason(BlockReason.Type.DOMAIN, domain));
        }
        return Optional.empty();
    }

    // ---- Persistence ----

    public boolean saveRules(String filename) {
        try (BufferedWriter w = Files.newBufferedWriter(Paths.get(filename))) {
            w.write("[BLOCKED_IPS]\n");
            for (String ip : getBlockedIPs()) {
                w.write(ip + "\n");
            }
            w.write("\n[BLOCKED_APPS]\n");
            for (AppType app : getBlockedApps()) {
                w.write(app.displayName() + "\n");
            }
            w.write("\n[BLOCKED_DOMAINS]\n");
            for (String domain : getBlockedDomains()) {
                w.write(domain + "\n");
            }
            w.write("\n[BLOCKED_PORTS]\n");
            portLock.readLock().lock();
            try {
                for (int port : blockedPorts) {
                    w.write(port + "\n");
                }
            } finally {
                portLock.readLock().unlock();
            }
        } catch (IOException e) {
            return false;
        }
        System.out.println("[RuleManager] Rules saved to: " + filename);
        return true;
    }

    public boolean loadRules(String filename) {
        try (BufferedReader r = Files.newBufferedReader(Paths.get(filename))) {
            String line;
            String currentSection = "";
            while ((line = r.readLine()) != null) {
                if (line.isEmpty()) {
                    continue;
                }
                if (line.charAt(0) == '[') {
                    currentSection = line;
                    continue;
                }
                switch (currentSection) {
                    case "[BLOCKED_IPS]":
                        blockIP(line);
                        break;
                    case "[BLOCKED_APPS]": {
                        AppType app = AppType.fromDisplayName(line);
                        if (app != null) {
                            blockApp(app);
                        }
                        break;
                    }
                    case "[BLOCKED_DOMAINS]":
                        blockDomain(line);
                        break;
                    case "[BLOCKED_PORTS]":
                        blockPort(Integer.parseInt(line.trim()));
                        break;
                    default:
                        // ignore unknown section
                }
            }
        } catch (IOException e) {
            return false;
        }
        System.out.println("[RuleManager] Rules loaded from: " + filename);
        return true;
    }

    public void clearAll() {
        ipLock.writeLock().lock();
        try {
            blockedIps.clear();
        } finally {
            ipLock.writeLock().unlock();
        }
        appLock.writeLock().lock();
        try {
            blockedApps.clear();
        } finally {
            appLock.writeLock().unlock();
        }
        domainLock.writeLock().lock();
        try {
            blockedDomains.clear();
            domainPatterns.clear();
        } finally {
            domainLock.writeLock().unlock();
        }
        portLock.writeLock().lock();
        try {
            blockedPorts.clear();
        } finally {
            portLock.writeLock().unlock();
        }
        System.out.println("[RuleManager] All rules cleared");
    }

    public RuleStats getStats() {
        RuleStats stats = new RuleStats();
        ipLock.readLock().lock();
        try {
            stats.blockedIps = blockedIps.size();
        } finally {
            ipLock.readLock().unlock();
        }
        appLock.readLock().lock();
        try {
            stats.blockedApps = blockedApps.size();
        } finally {
            appLock.readLock().unlock();
        }
        domainLock.readLock().lock();
        try {
            stats.blockedDomains = blockedDomains.size() + domainPatterns.size();
        } finally {
            domainLock.readLock().unlock();
        }
        portLock.readLock().lock();
        try {
            stats.blockedPorts = blockedPorts.size();
        } finally {
            portLock.readLock().unlock();
        }
        return stats;
    }

    static String ipToString(int ip) {
        return ((ip) & 0xFF) + "."
                + ((ip >>> 8) & 0xFF) + "."
                + ((ip >>> 16) & 0xFF) + "."
                + ((ip >>> 24) & 0xFF);
    }
}
