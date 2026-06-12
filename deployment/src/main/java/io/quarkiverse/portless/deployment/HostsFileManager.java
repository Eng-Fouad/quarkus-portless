package io.quarkiverse.portless.deployment;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;

import org.jboss.logging.Logger;

/**
 * Maintains a managed block in the OS hosts file:
 *
 * <pre>
 * # Added by Quarkus Portless
 * 127.0.0.1 quarkus.localhost
 * 127.0.0.2 postgres.localhost
 * # End of Quarkus Portless section
 * </pre>
 *
 * The block always contains exactly the mappings of the current run — stale entries from earlier runs
 * (e.g. a previous TLD) are removed. Direct writes are atomic (temp file + move) with a backup kept in
 * the state directory; when the hosts file is not writable, the new content is staged and copied with
 * one OS-appropriate elevated command. On macOS the elevated command also creates the extra loopback
 * aliases (127.0.0.2, ...) that the OS does not configure by default.
 */
final class HostsFileManager {

    private static final Logger LOG = Logger.getLogger("io.quarkiverse.portless");

    static final String BLOCK_START = "# Added by Quarkus Portless";
    static final String BLOCK_END = "# End of Quarkus Portless section";
    /** End marker written by pre-1.0 versions; still recognized when parsing. */
    static final String LEGACY_BLOCK_END = "# End of section";

    private HostsFileManager() {
    }

    static void ensureMappings(Map<String, String> domainToIp, boolean autoUpdate, Path stateDir) {
        if (domainToIp == null || domainToIp.isEmpty()) {
            return;
        }

        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        List<String> missingAliases = os.contains("mac") ? missingLoopbackAliases(domainToIp.values()) : List.of();

        try {
            Path hostsPath = os.contains("win")
                    ? Paths.get(System.getenv("SystemRoot"), "System32", "drivers", "etc", "hosts")
                    : Paths.get("/etc/hosts");

            List<String> existing = Files.exists(hostsPath) ? Files.readAllLines(hostsPath) : new ArrayList<>();
            List<String> updated = mergeManagedBlock(existing, domainToIp);

            if (updated.equals(existing) && missingAliases.isEmpty()) {
                return;
            }

            if (!autoUpdate) {
                StringBuilder lines = new StringBuilder();
                domainToIp.forEach((domain, ip) -> lines.append(String.format("%n  %s %s", ip, domain)));
                missingAliases.forEach(ip -> lines.append(String.format("%n  sudo ifconfig lo0 alias %s up", ip)));
                LOG.infof("Automatic hosts updates are disabled (quarkus.portless.hosts.auto-update=false). "
                        + "Make sure your hosts file contains these entries%s:%s",
                        missingAliases.isEmpty() ? "" : " and run these commands", lines);
                return;
            }

            LOG.infof("Updating the hosts file with %d domain(s): %s", domainToIp.size(), domainToIp.keySet());

            Files.createDirectories(stateDir);
            // Keep a backup of the pre-modification file
            if (Files.exists(hostsPath)) {
                Files.copy(hostsPath, stateDir.resolve("hosts.bak"), StandardCopyOption.REPLACE_EXISTING);
            }

            if (Files.isWritable(hostsPath) && missingAliases.isEmpty()) {
                writeAtomically(hostsPath, updated);
                LOG.info("Hosts file updated.");
                return;
            }

            Path staged = stateDir.resolve("hosts.tmp");
            Files.write(staged, updated, StandardCharsets.UTF_8);
            applyElevated(os, staged, hostsPath, missingAliases, domainToIp);
        } catch (Exception e) {
            LOG.warnf("Failed to update the hosts file automatically: %s", e.getMessage());
            printManualFallback(domainToIp);
        }
    }

    /**
     * Computes the new hosts file content. Pure function, unit-testable: the managed block is replaced
     * with exactly the current mappings (stale entries from earlier runs are dropped), and the block is
     * created if absent. Content outside the block is never touched.
     */
    static List<String> mergeManagedBlock(List<String> existingLines, Map<String, String> domainToIp) {
        List<String> before = new ArrayList<>();
        List<String> after = new ArrayList<>();
        boolean inBlock = false;
        boolean blockSeen = false;

        for (String line : existingLines) {
            String trimmed = line.trim();
            if (trimmed.equals(BLOCK_START)) {
                inBlock = true;
                blockSeen = true;
                continue;
            }
            if (inBlock) {
                if (trimmed.equals(BLOCK_END) || trimmed.equals(LEGACY_BLOCK_END)) {
                    inBlock = false;
                }
                continue;
            }
            (blockSeen ? after : before).add(line);
        }

        List<String> result = new ArrayList<>(before);
        if (!result.isEmpty() && !result.get(result.size() - 1).trim().isEmpty()) {
            result.add("");
        }
        result.add(BLOCK_START);
        domainToIp.forEach((domain, ip) -> result.add(ip + " " + domain));
        result.add(BLOCK_END);
        result.addAll(after);
        return result;
    }

    private static void writeAtomically(Path target, List<String> lines) throws IOException {
        Path temp = target.resolveSibling(target.getFileName() + ".portless-tmp");
        Files.write(temp, lines, StandardCharsets.UTF_8);
        try {
            Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (Exception e) {
            // Some filesystems refuse atomic replacement; fall back to a plain move
            Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private static void applyElevated(String os, Path staged, Path hostsPath, List<String> missingAliases,
            Map<String, String> expected) {
        String src = staged.toAbsolutePath().toString();
        String dst = hostsPath.toAbsolutePath().toString();

        Thread worker = new Thread(() -> {
            try {
                boolean launched;
                if (os.contains("win")) {
                    // Base64-encode the elevated command (UTF-16LE, as -EncodedCommand requires) so
                    // arbitrary characters in paths cannot break quoting.
                    String inner = "Copy-Item -LiteralPath '" + src.replace("'", "''")
                            + "' -Destination '" + dst.replace("'", "''") + "' -Force";
                    String encoded = Base64.getEncoder()
                            .encodeToString(inner.getBytes(StandardCharsets.UTF_16LE));
                    launched = run(120, "powershell", "-NoProfile", "-Command",
                            "Start-Process powershell -ArgumentList '-NoProfile','-EncodedCommand','" + encoded
                                    + "' -Verb RunAs -Wait -WindowStyle Hidden");
                } else if (os.contains("mac")) {
                    StringBuilder shell = new StringBuilder("cp -f " + posixQuote(src) + " " + posixQuote(dst));
                    for (String alias : missingAliases) {
                        shell.append(" && ifconfig lo0 alias ").append(alias).append(" up");
                    }
                    String script = "do shell script \"" + appleScriptEscape(shell.toString())
                            + "\" with administrator privileges";
                    launched = run(120, "osascript", "-e", script);
                } else {
                    launched = run(120, "pkexec", "cp", "-f", src, dst);
                }

                if (!launched) {
                    LOG.warn("The elevated hosts file update was cancelled or failed.");
                    printManualFallback(expected);
                    return;
                }
                verify(hostsPath, expected);
            } catch (Exception e) {
                LOG.warnf("Failed to update the hosts file: %s", e.getMessage());
                printManualFallback(expected);
            }
        }, "portless-hosts-update");
        worker.setDaemon(true);
        worker.start();
    }

    private static void verify(Path hostsPath, Map<String, String> expected) throws IOException {
        List<String> failed = new ArrayList<>();
        List<String> current = Files.exists(hostsPath) ? Files.readAllLines(hostsPath) : List.of();
        for (Map.Entry<String, String> entry : expected.entrySet()) {
            boolean found = current.stream()
                    .map(String::trim)
                    .anyMatch(line -> !line.startsWith("#") && line.matches("\\S+\\s+" + java.util.regex.Pattern.quote(entry.getKey()) + "(\\s.*)?"));
            if (!found) {
                failed.add(entry.getKey());
            }
        }
        if (failed.isEmpty()) {
            LOG.info("Hosts file updated.");
        } else {
            LOG.warnf("Hosts entries were not applied for: %s (security software may block hosts file changes)", failed);
            printManualFallback(expected);
        }
    }

    private static void printManualFallback(Map<String, String> mappings) {
        StringBuilder lines = new StringBuilder();
        mappings.forEach((domain, ip) -> lines.append(String.format("%n  %s %s", ip, domain)));
        LOG.warnf("Please add these lines to your hosts file manually:%s", lines);
    }

    /**
     * macOS only configures 127.0.0.1 on the loopback interface; other 127.x addresses must be added
     * as aliases. Detect missing ones by attempting to bind.
     */
    private static List<String> missingLoopbackAliases(Iterable<String> ips) {
        List<String> missing = new ArrayList<>();
        Set<String> distinct = new LinkedHashSet<>();
        ips.forEach(distinct::add);
        for (String ip : distinct) {
            if (ip.equals("127.0.0.1") || !ip.startsWith("127.")) {
                continue;
            }
            try (ServerSocket socket = new ServerSocket(0, 1, InetAddress.getByName(ip))) {
                // bindable: alias exists
            } catch (IOException e) {
                missing.add(ip);
            }
        }
        return missing;
    }

    private static String posixQuote(String value) {
        return "'" + value.replace("'", "'\\''") + "'";
    }

    private static String appleScriptEscape(String value) {
        return value.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    private static boolean run(int timeoutSeconds, String... command) throws Exception {
        Process process = new ProcessBuilder(command)
                .redirectErrorStream(true)
                .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .start();
        if (!process.waitFor(timeoutSeconds, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            return false;
        }
        return process.exitValue() == 0;
    }
}
