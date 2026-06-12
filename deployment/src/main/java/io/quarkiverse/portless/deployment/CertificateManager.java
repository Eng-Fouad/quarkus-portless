package io.quarkiverse.portless.deployment;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.Date;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.GeneralSubtree;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.NameConstraints;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.jboss.logging.Logger;

/**
 * Manages the local Portless CA and the server certificate the proxy serves.
 * <ul>
 * <li>The CA is generated once, kept under the state directory, and is <em>name-constrained</em> to the
 * configured TLD (plus {@code localhost} and 127.0.0.0/8) so that even if its key leaks, it cannot be
 * used to forge certificates for real-world domains.</li>
 * <li>The server certificate is cached on disk and only regenerated when the SAN set changes, the CA
 * changes, or it approaches expiry.</li>
 * <li>Keys use EC P-256: fast to generate (relevant on every fresh dev session) and universally supported.</li>
 * </ul>
 */
final class CertificateManager {

    private static final Logger LOG = Logger.getLogger("io.quarkiverse.portless");

    private static final String PASSWORD = ProxyServer.KEYSTORE_PASSWORD;
    private static final String CA_ALIAS = "portless-ca";
    private static final String SERVER_ALIAS = "portless";

    static final class ServerKeystore {
        final byte[] keystoreBytes;
        final Path caCertPath;
        final String caFingerprint;
        final Set<String> sans;

        ServerKeystore(byte[] keystoreBytes, Path caCertPath, String caFingerprint, Set<String> sans) {
            this.keystoreBytes = keystoreBytes;
            this.caCertPath = caCertPath;
            this.caFingerprint = caFingerprint;
            this.sans = sans;
        }
    }

    private CertificateManager() {
    }

    static ServerKeystore ensureServerKeystore(Path stateDir, Collection<String> domains, String tld) throws Exception {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
        Files.createDirectories(stateDir);
        restrictToOwner(stateDir);

        KeyPairGenerator keyPairGen = KeyPairGenerator.getInstance("EC", "BC");
        keyPairGen.initialize(new ECGenParameterSpec("secp256r1"));

        Set<String> sans = new TreeSet<>();
        sans.addAll(domains);
        sans.add(tld);
        sans.add("*." + tld);
        sans.add("localhost");
        sans.add("*.localhost");

        Path caKeystorePath = stateDir.resolve("ca.p12");
        Path caCertPath = stateDir.resolve("ca.crt");
        KeyStore.PrivateKeyEntry caEntry = loadCa(caKeystorePath);
        if (caEntry != null) {
            List<String> violations = findConstraintViolations((X509Certificate) caEntry.getCertificate(), sans);
            if (!violations.isEmpty()) {
                LOG.warnf("The existing Portless CA cannot vouch for %s (outside its name constraints, e.g. after a "
                        + "TLD change). Generating a replacement CA covering the new domains; it will be (re-)installed "
                        + "into the trust store.", violations);
                caEntry = null;
            }
        }
        if (caEntry == null) {
            caEntry = createCa(caKeystorePath, keyPairGen, tld, sans);
        }
        X509Certificate caCert = (X509Certificate) caEntry.getCertificate();

        // Always (re-)export the CA certificate as PEM: PEM is required by Linux's
        // update-ca-certificates and accepted by certutil (Windows) and security (macOS).
        Files.writeString(caCertPath, toPem(caCert));
        String caFingerprint = sha256Hex(caCert.getEncoded());

        Path serverKeystorePath = stateDir.resolve("server.p12");
        Path serverMetaPath = stateDir.resolve("server.meta");
        String wantedMeta = caFingerprint + "\n" + String.join(",", sans);

        if (Files.exists(serverKeystorePath) && Files.exists(serverMetaPath)) {
            List<String> meta = Files.readAllLines(serverMetaPath);
            if (meta.size() >= 3 && wantedMeta.equals(meta.get(0) + "\n" + meta.get(1))
                    && Instant.parse(meta.get(2)).isAfter(Instant.now().plus(30, ChronoUnit.DAYS))) {
                return new ServerKeystore(Files.readAllBytes(serverKeystorePath), caCertPath, caFingerprint, sans);
            }
        }

        byte[] keystoreBytes = generateServerKeystore(keyPairGen, caEntry, caCert, sans);
        Instant notAfter = Instant.now().plus(365, ChronoUnit.DAYS);
        Files.write(serverKeystorePath, keystoreBytes);
        Files.writeString(serverMetaPath, wantedMeta + "\n" + notAfter);
        restrictToOwner(serverKeystorePath);
        LOG.infof("Generated server certificate for %s", sans);
        return new ServerKeystore(keystoreBytes, caCertPath, caFingerprint, sans);
    }

    private static byte[] generateServerKeystore(KeyPairGenerator keyPairGen, KeyStore.PrivateKeyEntry caEntry,
            X509Certificate caCert, Set<String> sans) throws Exception {
        PrivateKey caKey = caEntry.getPrivateKey();
        X500Name issuer = X500Name.getInstance(caCert.getSubjectX500Principal().getEncoded());

        KeyPair serverKeyPair = keyPairGen.generateKeyPair();
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                issuer,
                new BigInteger(64, new SecureRandom()),
                Date.from(Instant.now().minus(1, ChronoUnit.DAYS)),
                Date.from(Instant.now().plus(365, ChronoUnit.DAYS)),
                new X500Name("CN=Portless Dev, O=Quarkiverse"),
                serverKeyPair.getPublic());

        JcaX509ExtensionUtils extensionUtils = new JcaX509ExtensionUtils();
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        builder.addExtension(Extension.keyUsage, true,
                new KeyUsage(KeyUsage.digitalSignature | KeyUsage.keyEncipherment));
        builder.addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth));
        builder.addExtension(Extension.subjectKeyIdentifier, false,
                extensionUtils.createSubjectKeyIdentifier(serverKeyPair.getPublic()));
        builder.addExtension(Extension.authorityKeyIdentifier, false,
                extensionUtils.createAuthorityKeyIdentifier(caCert));

        List<GeneralName> sanList = new ArrayList<>();
        for (String san : sans) {
            sanList.add(new GeneralName(GeneralName.dNSName, san));
        }
        sanList.add(new GeneralName(GeneralName.iPAddress, "127.0.0.1"));
        builder.addExtension(Extension.subjectAlternativeName, false,
                new GeneralNames(sanList.toArray(new GeneralName[0])));

        ContentSigner signer = new JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(caKey);
        X509Certificate serverCert = new JcaX509CertificateConverter().setProvider("BC")
                .getCertificate(builder.build(signer));

        KeyStore keystore = KeyStore.getInstance("PKCS12");
        keystore.load(null, null);
        keystore.setKeyEntry(SERVER_ALIAS, serverKeyPair.getPrivate(), PASSWORD.toCharArray(),
                new Certificate[] { serverCert, caCert });
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        keystore.store(out, PASSWORD.toCharArray());
        return out.toByteArray();
    }

    private static KeyStore.PrivateKeyEntry loadCa(Path caKeystorePath) {
        if (!Files.exists(caKeystorePath)) {
            return null;
        }
        try {
            KeyStore keystore = KeyStore.getInstance("PKCS12");
            try (InputStream in = Files.newInputStream(caKeystorePath)) {
                keystore.load(in, PASSWORD.toCharArray());
            }
            if (keystore.containsAlias(CA_ALIAS)) {
                KeyStore.PrivateKeyEntry entry = (KeyStore.PrivateKeyEntry) keystore.getEntry(CA_ALIAS,
                        new KeyStore.PasswordProtection(PASSWORD.toCharArray()));
                if (isUsableCa(entry)) {
                    return entry;
                }
                LOG.warn("The existing Portless CA was created by an older version (RSA key or missing "
                        + "name constraints); generating a replacement.");
            }
        } catch (Exception e) {
            LOG.warnf("Existing Portless CA keystore is unreadable (%s), recreating it.", e.getMessage());
        }
        return null;
    }

    private static KeyStore.PrivateKeyEntry createCa(Path caKeystorePath, KeyPairGenerator keyPairGen, String tld,
            Set<String> sans) throws Exception {
        KeyPair caKeyPair = keyPairGen.generateKeyPair();
        X500Name subject = new X500Name("CN=Portless Dev CA, O=Quarkiverse");
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                subject,
                new BigInteger(64, new SecureRandom()),
                Date.from(Instant.now().minus(1, ChronoUnit.DAYS)),
                Date.from(Instant.now().plus(3650, ChronoUnit.DAYS)),
                subject,
                caKeyPair.getPublic());

        JcaX509ExtensionUtils extensionUtils = new JcaX509ExtensionUtils();
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(0));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        builder.addExtension(Extension.subjectKeyIdentifier, false,
                extensionUtils.createSubjectKeyIdentifier(caKeyPair.getPublic()));

        // Name constraints: this CA can only sign certificates under the dev TLDs and the loopback
        // range. A leaked CA key therefore cannot be used to impersonate real-world domains.
        Set<String> permittedDns = new TreeSet<>();
        permittedDns.add("localhost");
        permittedDns.add(tld);
        for (String san : sans) {
            String bare = san.startsWith("*.") ? san.substring(2) : san;
            if (permittedDns.stream().noneMatch(p -> bare.equals(p) || bare.endsWith("." + p))) {
                // custom route domain outside the TLD: permit it explicitly
                permittedDns.add(bare);
            }
        }
        List<GeneralSubtree> permitted = new ArrayList<>();
        for (String dns : permittedDns) {
            permitted.add(new GeneralSubtree(new GeneralName(GeneralName.dNSName, dns)));
        }
        permitted.add(new GeneralSubtree(new GeneralName(GeneralName.iPAddress, "127.0.0.0/255.0.0.0")));
        builder.addExtension(Extension.nameConstraints, true,
                new NameConstraints(permitted.toArray(new GeneralSubtree[0]), null));

        ContentSigner signer = new JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC")
                .build(caKeyPair.getPrivate());
        X509Certificate caCert = new JcaX509CertificateConverter().setProvider("BC")
                .getCertificate(builder.build(signer));

        KeyStore keystore = KeyStore.getInstance("PKCS12");
        keystore.load(null, null);
        keystore.setKeyEntry(CA_ALIAS, caKeyPair.getPrivate(), PASSWORD.toCharArray(), new Certificate[] { caCert });
        try (OutputStream out = Files.newOutputStream(caKeystorePath)) {
            keystore.store(out, PASSWORD.toCharArray());
        }
        restrictToOwner(caKeystorePath);
        LOG.infof("Generated new Portless CA (name-constrained to %s and 127.0.0.0/8)", permittedDns);

        return (KeyStore.PrivateKeyEntry) keystore.getEntry(CA_ALIAS,
                new KeyStore.PasswordProtection(PASSWORD.toCharArray()));
    }

    /**
     * The CA must match what the current version generates: an EC key (the signer uses SHA256withECDSA)
     * and a name-constrained, time-valid certificate. CAs from older versions (unconstrained RSA) are
     * replaced.
     */
    private static boolean isUsableCa(KeyStore.PrivateKeyEntry entry) {
        if (entry == null || !"EC".equals(entry.getPrivateKey().getAlgorithm())) {
            return false;
        }
        if (!(entry.getCertificate() instanceof X509Certificate caCert)) {
            return false;
        }
        try {
            caCert.checkValidity(Date.from(Instant.now().plus(30, ChronoUnit.DAYS)));
        } catch (Exception e) {
            return false;
        }
        return caCert.getExtensionValue(Extension.nameConstraints.getId()) != null;
    }

    /** Returns the SANs the given CA is not allowed to sign for, per its name constraints. */
    private static List<String> findConstraintViolations(X509Certificate caCert, Set<String> sans) {
        List<String> violations = new ArrayList<>();
        byte[] extension = caCert.getExtensionValue(Extension.nameConstraints.getId());
        if (extension == null) {
            return violations;
        }
        try {
            NameConstraints constraints = NameConstraints.getInstance(
                    org.bouncycastle.asn1.ASN1OctetString.getInstance(extension).getOctets());
            List<String> permittedDns = new ArrayList<>();
            if (constraints.getPermittedSubtrees() != null) {
                for (GeneralSubtree subtree : constraints.getPermittedSubtrees()) {
                    if (subtree.getBase().getTagNo() == GeneralName.dNSName) {
                        permittedDns.add(subtree.getBase().getName().toString());
                    }
                }
            }
            for (String san : sans) {
                String bare = san.startsWith("*.") ? san.substring(2) : san;
                if (permittedDns.stream().noneMatch(p -> bare.equals(p) || bare.endsWith("." + p))) {
                    violations.add(san);
                }
            }
        } catch (Exception e) {
            LOG.debugf("Could not parse CA name constraints: %s", e.getMessage());
        }
        return violations;
    }

    private static String toPem(X509Certificate certificate) throws Exception {
        return "-----BEGIN CERTIFICATE-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                        .encodeToString(certificate.getEncoded())
                + "\n-----END CERTIFICATE-----\n";
    }

    static String sha256Hex(byte[] data) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);
        StringBuilder hex = new StringBuilder(digest.length * 2);
        for (byte b : digest) {
            hex.append(String.format("%02x", b));
        }
        return hex.toString();
    }

    /**
     * Best-effort restriction of a path to the owning user: POSIX permissions where supported,
     * an owner-only ACL on Windows. The directory holds the CA private key.
     */
    static void restrictToOwner(Path path) {
        try {
            Files.setPosixFilePermissions(path,
                    PosixFilePermissions.fromString(Files.isDirectory(path) ? "rwx------" : "rw-------"));
            return;
        } catch (UnsupportedOperationException e) {
            restrictToOwnerWindows(path);
            return;
        } catch (Exception e) {
            LOG.debugf("Could not set POSIX permissions on %s: %s", path, e.getMessage());
            return;
        }
    }

    private static void restrictToOwnerWindows(Path path) {
        try {
            AclFileAttributeView view = Files.getFileAttributeView(path, AclFileAttributeView.class);
            if (view == null) {
                return;
            }
            UserPrincipal owner = Files.getOwner(path);
            AclEntry ownerFullControl = AclEntry.newBuilder()
                    .setType(AclEntryType.ALLOW)
                    .setPrincipal(owner)
                    .setPermissions(EnumSet.allOf(AclEntryPermission.class))
                    .build();
            view.setAcl(List.of(ownerFullControl));
        } catch (Exception e) {
            LOG.debugf("Could not restrict ACL on %s: %s", path, e.getMessage());
        }
    }
}
