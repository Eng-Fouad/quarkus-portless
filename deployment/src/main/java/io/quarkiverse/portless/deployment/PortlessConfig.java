package io.quarkiverse.portless.deployment;

import java.util.Map;
import java.util.Optional;

import io.quarkus.runtime.annotations.ConfigPhase;
import io.quarkus.runtime.annotations.ConfigRoot;
import io.smallrye.config.ConfigMapping;
import io.smallrye.config.WithDefault;
import io.smallrye.config.WithName;

@ConfigMapping(prefix = "quarkus.portless")
@ConfigRoot(phase = ConfigPhase.BUILD_TIME)
public interface PortlessConfig {

    /**
     * Whether Portless is enabled. Portless only ever runs in dev and test modes, regardless of
     * this setting. In CI environments Portless is disabled unless this property is set explicitly.
     */
    @WithDefault("true")
    boolean enabled();

    /**
     * The port the HTTP reverse proxy listens on (host-header routing for the application and HTTP Dev Services).
     */
    @WithDefault("80")
    int httpPort();

    /**
     * The port the HTTPS reverse proxy listens on (TLS terminated with a locally generated certificate).
     */
    @WithDefault("443")
    int httpsPort();

    /**
     * The top-level domain used for generated domains, e.g. {@code quarkus.localhost}, {@code postgres.localhost}.
     */
    @WithDefault("localhost")
    String tld();

    /**
     * If set to true (the default), Portless keeps the hosts file up to date automatically
     * (may show an elevation prompt). Set to false to never touch the hosts file; Portless
     * then prints the entries to add manually.
     */
    @WithName("hosts.auto-update")
    @WithDefault("true")
    boolean hostsAutoUpdate();

    /**
     * If set to true (the default), Portless installs its root CA certificate into the operating system
     * trust store (may show an elevation/keychain prompt). The CA is name-constrained to the configured
     * TLD and 127.0.0.0/8, so it cannot be used to sign certificates for real-world domains. Set to
     * false to handle trust yourself; Portless then prints the certificate location and the command
     * to trust it manually.
     */
    @WithName("ca.auto-install")
    @WithDefault("true")
    boolean caAutoInstall();

    /**
     * Directory where Portless keeps its CA, server certificates and markers.
     * Defaults to {@code ~/.quarkus/portless}.
     */
    Optional<String> stateDir();

    /**
     * Custom routes.
     * <p>
     * Three forms are supported:
     * <ul>
     * <li>{@code quarkus.portless.routes.<service>=<domain>} — renames the domain of a known service
     * ({@code quarkus}, {@code postgres}, {@code mysql}, {@code redis}, ...). A bare name gets the
     * configured TLD appended.</li>
     * <li>{@code quarkus.portless.routes.<domain>=<port>} — exposes an HTTP service running on
     * {@code localhost:<port>} under {@code <domain>} via the host-header proxy.</li>
     * <li>{@code quarkus.portless.routes.<domain>=tcp:<port>} — exposes a raw TCP service running on
     * {@code localhost:<port>} under {@code <domain>} on a dedicated loopback IP, listening on the same port.</li>
     * </ul>
     */
    Map<String, String> routes();
}
