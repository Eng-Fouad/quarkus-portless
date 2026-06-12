package io.quarkiverse.portless.deployment;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import org.eclipse.microprofile.config.ConfigProvider;
import org.jboss.logging.Logger;

import io.quarkus.deployment.IsDevServicesSupportedByLaunchMode;
import io.quarkus.deployment.annotations.BuildStep;
import io.quarkus.deployment.builditem.CuratedApplicationShutdownBuildItem;
import io.quarkus.deployment.builditem.DevServicesLauncherConfigResultBuildItem;
import io.quarkus.deployment.builditem.DevServicesResultBuildItem;
import io.quarkus.deployment.builditem.FeatureBuildItem;
import io.quarkus.deployment.builditem.LaunchModeBuildItem;
import io.quarkus.deployment.builditem.ServiceStartBuildItem;
import io.quarkus.devservices.crossclassloader.runtime.RunningDevServicesRegistry;
import io.quarkus.devservices.crossclassloader.runtime.RunningService;
import io.quarkus.runtime.LaunchMode;

/**
 * Runs Portless entirely at augmentation time, in dev and test modes only (the modes where Dev
 * Services exist): nothing in this module (the proxy, BouncyCastle, hosts/trust management) is
 * ever part of a production application. In CI environments Portless disables itself unless
 * {@code quarkus.portless.enabled} is set explicitly, so test runs never hang on elevation prompts.
 * <p>
 * Wiring happens in two phases. Legacy ("discovered") Dev Services publish their config through
 * build items and are wired immediately. Modern ("owned"/Startable) Dev Services — datasources
 * among them — are only started by {@code StartupActionImpl} <em>after</em> augmentation, so a
 * short background poll of the cross-classloader {@link RunningDevServicesRegistry} picks them up
 * and completes the wiring. The hosts file is written once, after the late phase, so the user sees
 * a single elevation prompt covering all domains.
 * <p>
 * Static state lives in the augmentation classloader, which survives live reloads — the proxy keeps
 * running across reloads and only the mappings are refreshed.
 */
class PortlessProcessor {

    private static final Logger LOG = Logger.getLogger("io.quarkiverse.portless");
    private static final String FEATURE = "portless";
    private static final long LATE_DISCOVERY_TIMEOUT_MS = 30_000;

    // ---- state surviving live reloads ----
    private static volatile ProxyServer proxyServer;
    private static volatile Set<String> activeSans = Set.of();
    private static volatile boolean closeTaskRegistered;
    private static final Map<String, String> dynamicIps = new ConcurrentHashMap<>();
    private static final AtomicInteger nextDynamicIp = new AtomicInteger(20);
    /** Invalidates in-flight late-discovery pollers when a new augmentation runs. */
    private static final AtomicLong wiringGeneration = new AtomicLong();

    /** Immutable snapshot of everything the wiring needs, usable from the late-discovery thread. */
    private record Settings(String tld, Path stateDir, int httpPort, int httpsPort, boolean hostsAutoUpdate,
            boolean caAutoInstall, int appPort, Map<KnownService, String> domainOverrides,
            Map<String, Integer> customHttpRoutes, Map<String, Integer> customTcpRoutes, String launchModeName) {
    }

    @BuildStep
    FeatureBuildItem feature() {
        return new FeatureBuildItem(FEATURE);
    }

    @BuildStep(onlyIf = IsDevServicesSupportedByLaunchMode.class)
    ServiceStartBuildItem startPortless(PortlessConfig config,
            List<DevServicesResultBuildItem> devServicesResults,
            Optional<DevServicesLauncherConfigResultBuildItem> devServicesConfig,
            LaunchModeBuildItem launchMode,
            CuratedApplicationShutdownBuildItem shutdown) {
        if (!config.enabled()) {
            return null;
        }
        // Continuous-testing test applications run inside the dev mode JVM and share this processor's
        // static state — the dev mode proxy already serves; a second wiring would clobber and then
        // shut it down.
        if (launchMode.isAuxiliaryApplication()) {
            return null;
        }
        if (isCiEnvironment() && !isExplicitlyEnabled()) {
            LOG.debug("CI environment detected; Portless is disabled (set quarkus.portless.enabled=true to force)");
            return null;
        }

        String tld = normalizeTld(config.tld());
        Path stateDir = config.stateDir().map(Paths::get)
                .orElseGet(() -> Paths.get(System.getProperty("user.home"), ".quarkus", "portless"));

        Map<KnownService, String> domainOverrides = new EnumMap<>(KnownService.class);
        Map<String, Integer> customHttpRoutes = new LinkedHashMap<>();
        Map<String, Integer> customTcpRoutes = new LinkedHashMap<>();
        parseRoutes(config.routes(), tld, domainOverrides, customHttpRoutes, customTcpRoutes);

        boolean isTest = launchMode.getLaunchMode() == LaunchMode.TEST;
        int appPort = ConfigProvider.getConfig()
                .getOptionalValue(isTest ? "quarkus.http.test-port" : "quarkus.http.port", Integer.class)
                .orElse(isTest ? 8081 : 8080);
        Settings settings = new Settings(tld, stateDir, config.httpPort(), config.httpsPort(),
                config.hostsAutoUpdate(), config.caAutoInstall(), appPort, domainOverrides,
                customHttpRoutes, customTcpRoutes, launchMode.getLaunchMode().name());

        // Config of legacy/"discovered" Dev Services, available right now
        Map<String, String> immediateProps = new LinkedHashMap<>();
        for (DevServicesResultBuildItem result : devServicesResults) {
            if (result.getConfig() != null) {
                immediateProps.putAll(result.getConfig());
            }
        }
        devServicesConfig.ifPresent(c -> immediateProps.putAll(c.getConfig()));

        long generation = wiringGeneration.incrementAndGet();
        boolean expectLateServices = !devServicesResults.isEmpty();

        // Wire what we already know; defer the hosts file write to the late phase when more
        // services are expected, so the user gets a single elevation prompt with everything.
        wire(settings, immediateProps, !expectLateServices);

        synchronized (PortlessProcessor.class) {
            if (!closeTaskRegistered) {
                closeTaskRegistered = true;
                shutdown.addCloseTask(PortlessProcessor::shutdownProxy, false);
            }
        }

        if (expectLateServices) {
            Thread poller = new Thread(() -> lateWiring(settings, immediateProps, generation),
                    "portless-late-discovery");
            poller.setDaemon(true);
            poller.start();
        }

        return new ServiceStartBuildItem(FEATURE);
    }

    /**
     * Waits for {@code StartupActionImpl} to start the owned (Startable) Dev Services, then completes
     * the wiring with their config merged in. Returns quickly on live reload, where the registry is
     * already populated.
     */
    private static void lateWiring(Settings settings, Map<String, String> immediateProps, long generation) {
        Set<RunningService> services = Set.of();
        long deadline = System.currentTimeMillis() + LATE_DISCOVERY_TIMEOUT_MS;
        while (System.currentTimeMillis() < deadline && wiringGeneration.get() == generation) {
            services = RunningDevServicesRegistry.INSTANCE.getAllRunningServices(settings.launchModeName());
            if (services != null && !services.isEmpty()) {
                break;
            }
            try {
                Thread.sleep(250);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
        }
        if (wiringGeneration.get() != generation) {
            return; // a newer augmentation took over
        }

        Map<String, String> merged = new LinkedHashMap<>(immediateProps);
        if (services != null) {
            for (RunningService service : services) {
                if (service.configs() != null) {
                    merged.putAll(service.configs());
                }
            }
        }
        wire(settings, merged, true);
    }

    /** Recomputes the full mapping set and brings proxy, certificate, trust store and hosts file in sync. */
    private static synchronized void wire(Settings settings, Map<String, String> devServicesProps, boolean writeHosts) {
        List<DiscoveredEndpoint> endpoints = DevServiceClassifier.classify(devServicesProps);

        Map<String, Integer> httpMappings = new LinkedHashMap<>();
        List<ProxyServer.TcpMapping> tcpMappings = new ArrayList<>();
        Map<String, String> hostsMappings = new LinkedHashMap<>();
        Set<String> domains = new LinkedHashSet<>();

        String quarkusDomain = settings.domainOverrides().getOrDefault(KnownService.QUARKUS,
                KnownService.QUARKUS.defaultDomain(settings.tld()));
        addHttpRoute(quarkusDomain, settings.appPort(), httpMappings, hostsMappings, domains);

        for (DiscoveredEndpoint endpoint : endpoints) {
            String domain = endpoint.service() != null && endpoint.name() == null
                    ? settings.domainOverrides().getOrDefault(endpoint.service(), endpoint.defaultDomain(settings.tld()))
                    : endpoint.defaultDomain(settings.tld());
            if (endpoint.service() != null && endpoint.service().kind == KnownService.Kind.HTTP) {
                addHttpRoute(domain, endpoint.targetPort(), httpMappings, hostsMappings, domains);
                LOG.infof("Discovered %s on port %d -> http(s)://%s (from %s)",
                        endpoint.service().id, endpoint.targetPort(), domain, endpoint.sourceProperty());
            } else {
                int listenPort = endpoint.service() != null ? endpoint.service().defaultPort : endpoint.targetPort();
                String ip = ipFor(domain, endpoint.service());
                tcpMappings.add(new ProxyServer.TcpMapping(domain, ip, listenPort, endpoint.targetPort()));
                hostsMappings.put(domain, ip);
                domains.add(domain);
                LOG.infof("Discovered %s on port %d -> %s:%d (from %s)",
                        endpoint.service() != null ? endpoint.service().id : endpoint.name(),
                        endpoint.targetPort(), domain, listenPort, endpoint.sourceProperty());
            }
        }

        settings.customHttpRoutes().forEach((domain, port) -> addHttpRoute(domain, port, httpMappings, hostsMappings, domains));
        settings.customTcpRoutes().forEach((domain, port) -> {
            String ip = ipFor(domain, null);
            tcpMappings.add(new ProxyServer.TcpMapping(domain, ip, port, port));
            hostsMappings.put(domain, ip);
            domains.add(domain);
        });

        if (writeHosts) {
            HostsFileManager.ensureMappings(hostsMappings, settings.hostsAutoUpdate(), settings.stateDir());
        }

        CertificateManager.ServerKeystore keystore;
        try {
            keystore = CertificateManager.ensureServerKeystore(settings.stateDir(), domains, settings.tld());
        } catch (Exception e) {
            LOG.error("Portless failed to prepare its TLS certificate; the proxy will not start", e);
            return;
        }

        Thread trustThread = new Thread(
                () -> TrustStoreManager.installIfNeeded(settings.stateDir(), keystore.caCertPath,
                        keystore.caFingerprint, settings.caAutoInstall()),
                "portless-ca-trust");
        trustThread.setDaemon(true);
        trustThread.start();

        if (proxyServer != null && !proxyServer.matchesPorts(settings.httpPort(), settings.httpsPort())) {
            proxyServer.stop();
            proxyServer = null;
        }
        boolean isNew = proxyServer == null;
        if (isNew) {
            proxyServer = new ProxyServer(settings.httpPort(), settings.httpsPort());
        }
        proxyServer.setHttpMappings(httpMappings);
        proxyServer.syncTcpMappings(tcpMappings);
        if (isNew) {
            try {
                proxyServer.start(keystore.keystoreBytes);
                activeSans = keystore.sans;
            } catch (Exception e) {
                LOG.error("Portless failed to start its proxy", e);
                proxyServer.stop();
                proxyServer = null;
                return;
            }
            LOG.infof("Portless is up: https://%s/ (proxy ports %d/%d)", quarkusDomain, settings.httpPort(),
                    settings.httpsPort());
        } else if (!activeSans.equals(keystore.sans)) {
            proxyServer.updateKeystore(keystore.keystoreBytes);
            activeSans = keystore.sans;
        }
    }

    private static void shutdownProxy() {
        synchronized (PortlessProcessor.class) {
            wiringGeneration.incrementAndGet();
            if (proxyServer != null) {
                proxyServer.stop();
                proxyServer = null;
            }
            activeSans = Set.of();
            closeTaskRegistered = false;
            dynamicIps.clear();
            nextDynamicIp.set(20);
        }
    }

    private static void addHttpRoute(String domain, int port, Map<String, Integer> httpMappings,
            Map<String, String> hostsMappings, Set<String> domains) {
        Integer previous = httpMappings.putIfAbsent(domain, port);
        if (previous != null && previous != port) {
            LOG.warnf("Domain '%s' is already routed to port %d; ignoring duplicate route to port %d",
                    domain, previous, port);
            return;
        }
        hostsMappings.put(domain, "127.0.0.1");
        domains.add(domain);
    }

    /** Known services get a stable dedicated IP; everything else gets one allocated from 127.0.0.20 up. */
    private static String ipFor(String domain, KnownService service) {
        if (service != null && service.loopbackIp != null) {
            return service.loopbackIp;
        }
        return dynamicIps.computeIfAbsent(domain.toLowerCase(Locale.ROOT),
                d -> "127.0.0." + nextDynamicIp.getAndIncrement());
    }

    private static void parseRoutes(Map<String, String> routes, String tld,
            Map<KnownService, String> domainOverrides,
            Map<String, Integer> customHttpRoutes,
            Map<String, Integer> customTcpRoutes) {
        if (routes == null) {
            return;
        }
        for (Map.Entry<String, String> entry : routes.entrySet()) {
            String key = stripQuotes(entry.getKey());
            String value = stripQuotes(entry.getValue());

            if (value.toLowerCase(Locale.ROOT).startsWith("tcp:")) {
                Integer port = parsePort(value.substring(4));
                if (port == null) {
                    LOG.warnf("Ignoring route '%s=%s': invalid TCP port", key, entry.getValue());
                    continue;
                }
                customTcpRoutes.put(qualify(key, tld), port);
                continue;
            }

            Integer port = parsePort(value);
            if (port != null) {
                customHttpRoutes.put(qualify(key, tld), port);
                continue;
            }

            KnownService service = KnownService.fromRouteKey(key);
            if (service != null) {
                domainOverrides.put(service, qualify(value, tld));
            } else {
                LOG.warnf("Ignoring route '%s=%s': '%s' is not a known service and the value is not a port",
                        key, entry.getValue(), key);
            }
        }
    }

    private static String qualify(String domain, String tld) {
        return domain.contains(".") ? domain.toLowerCase(Locale.ROOT)
                : domain.toLowerCase(Locale.ROOT) + "." + tld;
    }

    private static String stripQuotes(String value) {
        if (value != null && value.length() > 1 && value.startsWith("\"") && value.endsWith("\"")) {
            return value.substring(1, value.length() - 1);
        }
        return value;
    }

    private static Integer parsePort(String value) {
        try {
            int port = Integer.parseInt(value.trim());
            return port > 0 && port <= 65535 ? port : null;
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static String normalizeTld(String tld) {
        String normalized = tld.toLowerCase(Locale.ROOT);
        return normalized.startsWith(".") ? normalized.substring(1) : normalized;
    }

    private static boolean isCiEnvironment() {
        for (String variable : List.of("CI", "GITHUB_ACTIONS", "GITLAB_CI", "JENKINS_URL", "TF_BUILD",
                "BUILDKITE", "CIRCLECI", "TRAVIS")) {
            String value = System.getenv(variable);
            if (value != null && !value.isEmpty() && !"false".equalsIgnoreCase(value)) {
                return true;
            }
        }
        return false;
    }

    /** True when the user set quarkus.portless.enabled themselves (as opposed to the default applying). */
    private static boolean isExplicitlyEnabled() {
        return ConfigProvider.getConfig().getConfigValue("quarkus.portless.enabled").getRawValue() != null;
    }
}
