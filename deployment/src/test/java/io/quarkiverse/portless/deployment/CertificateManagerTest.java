package io.quarkiverse.portless.deployment;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

public class CertificateManagerTest {

    @TempDir
    Path stateDir;

    @Test
    public void generatesCaAndServerCertificate() throws Exception {
        CertificateManager.ServerKeystore result = CertificateManager.ensureServerKeystore(
                stateDir, Set.of("quarkus.localhost", "postgres.localhost"), "localhost");

        assertNotNull(result.keystoreBytes);
        assertTrue(Files.exists(result.caCertPath), "ca.crt must be exported");
        assertTrue(Files.readString(result.caCertPath).startsWith("-----BEGIN CERTIFICATE-----"),
                "ca.crt must be PEM (required by Linux update-ca-certificates)");

        KeyStore keystore = KeyStore.getInstance("PKCS12");
        keystore.load(new ByteArrayInputStream(result.keystoreBytes), "changeit".toCharArray());
        Certificate[] chain = keystore.getCertificateChain("portless");
        assertEquals(2, chain.length, "keystore must contain leaf + CA chain");

        X509Certificate leaf = (X509Certificate) chain[0];
        X509Certificate ca = (X509Certificate) chain[1];

        // Leaf SANs
        List<String> sans = leaf.getSubjectAlternativeNames().stream()
                .map(entry -> String.valueOf(entry.get(1)))
                .toList();
        assertTrue(sans.contains("quarkus.localhost"));
        assertTrue(sans.contains("postgres.localhost"));
        assertTrue(sans.contains("*.localhost"));
        assertTrue(sans.contains("localhost"));

        // CA must be a constrained CA
        assertEquals(0, ca.getBasicConstraints(), "CA path length must be 0");
        assertNotNull(ca.getExtensionValue("2.5.29.30"), "CA must carry a NameConstraints extension");
        assertTrue(ca.getCriticalExtensionOIDs().contains("2.5.29.30"), "NameConstraints must be critical");

        // Leaf must not be a CA and must verify against the CA
        assertEquals(-1, leaf.getBasicConstraints());
        leaf.verify(ca.getPublicKey());
        assertNotNull(result.caFingerprint);
        assertEquals(64, result.caFingerprint.length());
    }

    @Test
    public void regeneratesCaWhenTldOutgrowsNameConstraints() throws Exception {
        CertificateManager.ServerKeystore first = CertificateManager.ensureServerKeystore(
                stateDir, Set.of("quarkus.localhost"), "localhost");

        // Switching the TLD puts the new domains outside the old CA's name constraints:
        // the CA must be regenerated (with the new TLD permitted), not reused.
        CertificateManager.ServerKeystore second = CertificateManager.ensureServerKeystore(
                stateDir, Set.of("my-app.fouad"), "fouad");

        assertFalse(first.caFingerprint.equals(second.caFingerprint), "CA must be regenerated for the new TLD");

        KeyStore keystore = KeyStore.getInstance("PKCS12");
        keystore.load(new ByteArrayInputStream(second.keystoreBytes), "changeit".toCharArray());
        X509Certificate leaf = (X509Certificate) keystore.getCertificateChain("portless")[0];
        X509Certificate ca = (X509Certificate) keystore.getCertificateChain("portless")[1];
        assertTrue(leaf.getSubjectAlternativeNames().stream().anyMatch(e -> "my-app.fouad".equals(e.get(1))));
        leaf.verify(ca.getPublicKey());

        // The regenerated CA must keep covering localhost too, and a third call must reuse it
        CertificateManager.ServerKeystore third = CertificateManager.ensureServerKeystore(
                stateDir, Set.of("quarkus.localhost", "my-app.fouad"), "fouad");
        assertEquals(second.caFingerprint, third.caFingerprint, "regenerated CA must cover localhost and the new TLD");
    }

    @Test
    public void replacesLegacyRsaCa() throws Exception {
        writeLegacyRsaCa(stateDir.resolve("ca.p12"));

        CertificateManager.ServerKeystore result = CertificateManager.ensureServerKeystore(
                stateDir, Set.of("quarkus.localhost"), "localhost");

        KeyStore keystore = KeyStore.getInstance("PKCS12");
        keystore.load(new ByteArrayInputStream(result.keystoreBytes), "changeit".toCharArray());
        X509Certificate ca = (X509Certificate) keystore.getCertificateChain("portless")[1];
        assertEquals("EC", ca.getPublicKey().getAlgorithm(), "legacy RSA CA must be replaced with an EC CA");
        assertNotNull(ca.getExtensionValue("2.5.29.30"), "replacement CA must carry name constraints");
    }

    /** Replicates the CA produced by the pre-rewrite version: self-signed RSA 2048, no name constraints. */
    private static void writeLegacyRsaCa(Path caPath) throws Exception {
        if (java.security.Security.getProvider("BC") == null) {
            java.security.Security.addProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider());
        }
        java.security.KeyPairGenerator generator = java.security.KeyPairGenerator.getInstance("RSA", "BC");
        generator.initialize(2048);
        java.security.KeyPair keyPair = generator.generateKeyPair();
        org.bouncycastle.asn1.x500.X500Name subject = new org.bouncycastle.asn1.x500.X500Name(
                "CN=Portless Dev CA, O=Quarkiverse, C=US");
        org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder builder = new org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder(
                subject, java.math.BigInteger.valueOf(System.currentTimeMillis()),
                new java.util.Date(System.currentTimeMillis() - 86_400_000L),
                new java.util.Date(System.currentTimeMillis() + 86_400_000L * 3650), subject, keyPair.getPublic());
        builder.addExtension(org.bouncycastle.asn1.x509.Extension.basicConstraints, true,
                new org.bouncycastle.asn1.x509.BasicConstraints(true));
        X509Certificate caCert = new org.bouncycastle.cert.jcajce.JcaX509CertificateConverter().setProvider("BC")
                .getCertificate(builder.build(new org.bouncycastle.operator.jcajce.JcaContentSignerBuilder(
                        "SHA256withRSA").setProvider("BC").build(keyPair.getPrivate())));
        KeyStore keystore = KeyStore.getInstance("PKCS12");
        keystore.load(null, null);
        keystore.setKeyEntry("portless-ca", keyPair.getPrivate(), "changeit".toCharArray(),
                new Certificate[] { caCert });
        try (java.io.OutputStream out = Files.newOutputStream(caPath)) {
            keystore.store(out, "changeit".toCharArray());
        }
    }

    @Test
    public void cachesServerCertificateUntilSansChange() throws Exception {
        Set<String> domains = Set.of("quarkus.localhost");
        CertificateManager.ServerKeystore first = CertificateManager.ensureServerKeystore(stateDir, domains, "localhost");
        CertificateManager.ServerKeystore second = CertificateManager.ensureServerKeystore(stateDir, domains, "localhost");
        assertArrayEquals(first.keystoreBytes, second.keystoreBytes, "unchanged SAN set must reuse cached keystore");

        CertificateManager.ServerKeystore third = CertificateManager.ensureServerKeystore(
                stateDir, Set.of("quarkus.localhost", "redis.localhost"), "localhost");
        assertFalse(java.util.Arrays.equals(first.keystoreBytes, third.keystoreBytes),
                "changed SAN set must regenerate the certificate");
        assertEquals(first.caFingerprint, third.caFingerprint, "the CA must be reused");
    }
}
