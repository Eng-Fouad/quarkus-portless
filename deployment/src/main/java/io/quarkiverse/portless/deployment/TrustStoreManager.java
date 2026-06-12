package io.quarkiverse.portless.deployment;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Locale;
import java.util.concurrent.TimeUnit;

import org.jboss.logging.Logger;

/**
 * Installs the Portless CA into the operating system trust store — only when explicitly enabled
 * via {@code quarkus.portless.ca.auto-install=true}. The trust marker records the CA fingerprint,
 * so a regenerated CA is detected and installed (or re-announced) instead of being silently skipped.
 */
final class TrustStoreManager {

    private static final Logger LOG = Logger.getLogger("io.quarkiverse.portless");

    private static volatile String instructionsShownFor;

    private TrustStoreManager() {
    }

    static void installIfNeeded(Path stateDir, Path caCertPath, String caFingerprint, boolean autoInstall) {
        Path marker = stateDir.resolve("trusted.marker");
        try {
            if (Files.exists(marker) && caFingerprint.equals(Files.readString(marker).trim())) {
                return;
            }
        } catch (Exception e) {
            // unreadable marker: proceed as if not trusted
        }

        if (!autoInstall) {
            printManualInstructions(caCertPath, caFingerprint);
            return;
        }

        LOG.info("Installing the Portless CA certificate into the OS trust store (this may prompt for confirmation)...");
        boolean success = false;
        try {
            String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
            String cert = caCertPath.toAbsolutePath().toString();
            if (os.contains("win")) {
                // Remove stale Portless CAs (e.g. after a CA regeneration) so the store does not accumulate
                // entries; then add the current one. User-level store: no administrator privileges required,
                // Windows shows a consent dialog.
                run("certutil", "-user", "-delstore", "ROOT", "Portless Dev CA");
                success = run("certutil", "-user", "-addstore", "-f", "ROOT", cert);
            } else if (os.contains("mac")) {
                String loginKeychain = System.getProperty("user.home") + "/Library/Keychains/login.keychain-db";
                if (!Files.exists(Paths.get(loginKeychain))) {
                    loginKeychain = System.getProperty("user.home") + "/Library/Keychains/login.keychain";
                }
                run("security", "delete-certificate", "-c", "Portless Dev CA", loginKeychain);
                success = run("security", "add-trusted-cert", "-d", "-r", "trustRoot", "-k", loginKeychain, cert);
            } else if (os.contains("nix") || os.contains("nux")) {
                if (Files.isDirectory(Paths.get("/usr/local/share/ca-certificates"))) {
                    success = run("pkexec", "cp", cert, "/usr/local/share/ca-certificates/quarkus-portless-ca.crt")
                            && run("pkexec", "update-ca-certificates");
                } else if (Files.isDirectory(Paths.get("/etc/pki/ca-trust/source/anchors"))) {
                    success = run("pkexec", "cp", cert, "/etc/pki/ca-trust/source/anchors/quarkus-portless-ca.crt")
                            && run("pkexec", "update-ca-trust");
                }
            }
        } catch (Exception e) {
            LOG.warnf("Error installing the Portless CA certificate: %s", e.getMessage());
        }

        if (success) {
            try {
                Files.writeString(marker, caFingerprint);
            } catch (Exception e) {
                LOG.debugf("Could not write trust marker: %s", e.getMessage());
            }
            LOG.info("Portless CA certificate trusted successfully.");
        } else {
            LOG.warn("Could not install the Portless CA certificate automatically.");
            printManualInstructions(caCertPath, caFingerprint);
        }
    }

    private static void printManualInstructions(Path caCertPath, String caFingerprint) {
        // Avoid repeating the banner on every live reload
        if (caFingerprint.equals(instructionsShownFor)) {
            return;
        }
        instructionsShownFor = caFingerprint;

        String cert = caCertPath.toAbsolutePath().toString();
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        String command;
        if (os.contains("win")) {
            command = "certutil -user -addstore -f ROOT \"" + cert + "\"";
        } else if (os.contains("mac")) {
            command = "security add-trusted-cert -d -r trustRoot -k ~/Library/Keychains/login.keychain-db '" + cert + "'";
        } else {
            command = "sudo cp '" + cert + "' /usr/local/share/ca-certificates/quarkus-portless-ca.crt && sudo update-ca-certificates";
        }
        LOG.infof("HTTPS will show certificate warnings until the Portless CA is trusted.%n"
                + "  CA certificate: %s%n"
                + "  Trust it with:  %s%n"
                + "  Or set quarkus.portless.ca.auto-install=true to let Portless install it.", cert, command);
    }

    private static boolean run(String... command) throws Exception {
        Process process = new ProcessBuilder(command)
                .redirectErrorStream(true)
                .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .start();
        if (!process.waitFor(60, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            return false;
        }
        return process.exitValue() == 0;
    }
}
