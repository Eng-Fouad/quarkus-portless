package io.quarkiverse.portless.deployment;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.jboss.logging.Logger;

/**
 * Turns the configuration produced by Dev Services ({@code DevServicesResultBuildItem} /
 * {@code DevServicesLauncherConfigResultBuildItem}) into discovered endpoints.
 * <p>
 * Unlike scanning the whole application config, the Dev Services config map is small and
 * authoritative: every entry was injected by a dev service that actually started.
 */
final class DevServiceClassifier {

    private static final Logger LOG = Logger.getLogger(DevServiceClassifier.class);

    private static final Pattern LOOPBACK_PORT = Pattern.compile("(?:localhost|127\\.0\\.0\\.1):(\\d{1,5})");

    private static final Pattern DATASOURCE_URL = Pattern
            .compile("^quarkus\\.datasource(?:\\.\"?([^.\"]+)\"?)?\\.(?:jdbc\\.url|reactive\\.url)$");
    private static final Pattern REDIS_HOSTS = Pattern.compile("^quarkus\\.redis(?:\\.\"?([^.\"]+)\"?)?\\.hosts$");
    private static final Pattern MONGODB_URL = Pattern
            .compile("^quarkus\\.mongodb(?:\\.\"?([^.\"]+)\"?)?\\.(?:connection-string|hosts)$");
    private static final Pattern KAFKA_SERVERS = Pattern.compile("^(?:kafka\\.bootstrap\\.servers|quarkus\\.kafka\\.bootstrap-servers)$");
    private static final Pattern ELASTICSEARCH_HOSTS = Pattern.compile("^quarkus\\.(?:[a-z0-9-]+\\.)*elasticsearch\\.hosts$");
    private static final Pattern KEYCLOAK_URL = Pattern
            .compile("^(?:quarkus\\.oidc(?:\\.\"?[^.\"]+\"?)?\\.auth-server-url|quarkus\\.keycloak\\.admin-client\\.server-url|keycloak\\.url)$");
    private static final Pattern AMQP_PORT = Pattern.compile("^(?:amqp|rabbitmq)-port$");

    private DevServiceClassifier() {
    }

    static List<DiscoveredEndpoint> classify(Map<String, String> devServicesConfig) {
        List<DiscoveredEndpoint> endpoints = new ArrayList<>();
        Set<String> seenDomainKeys = new HashSet<>();

        for (Map.Entry<String, String> entry : devServicesConfig.entrySet()) {
            String key = entry.getKey();
            String value = entry.getValue();
            if (value == null || value.isEmpty()) {
                continue;
            }
            DiscoveredEndpoint endpoint = classifyEntry(key, value);
            if (endpoint == null) {
                continue;
            }
            // Multiple properties usually describe the same service (jdbc + reactive URL, host + port);
            // keep the first endpoint per service/name pair.
            String dedupKey = (endpoint.service() != null ? endpoint.service().id : "?") + "/" + endpoint.name();
            if (seenDomainKeys.add(dedupKey)) {
                endpoints.add(endpoint);
            }
        }
        return endpoints;
    }

    private static DiscoveredEndpoint classifyEntry(String key, String value) {
        Matcher amqpPort = AMQP_PORT.matcher(key);
        if (amqpPort.matches()) {
            int port = parsePlainPort(value);
            return port > 0 ? new DiscoveredEndpoint(KnownService.RABBITMQ, null, port, key) : null;
        }

        int port = extractLoopbackPort(value);
        if (port <= 0) {
            return null;
        }

        Matcher m = DATASOURCE_URL.matcher(key);
        if (m.matches()) {
            KnownService db = databaseKind(value);
            if (db == null) {
                LOG.debugf("Ignoring datasource with unrecognized database kind: %s=%s", key, value);
                return null;
            }
            return new DiscoveredEndpoint(db, m.group(1), port, key);
        }
        m = REDIS_HOSTS.matcher(key);
        if (m.matches()) {
            return new DiscoveredEndpoint(KnownService.REDIS, m.group(1), port, key);
        }
        m = MONGODB_URL.matcher(key);
        if (m.matches()) {
            return new DiscoveredEndpoint(KnownService.MONGODB, m.group(1), port, key);
        }
        if (KAFKA_SERVERS.matcher(key).matches()) {
            return new DiscoveredEndpoint(KnownService.KAFKA, null, port, key);
        }
        if (ELASTICSEARCH_HOSTS.matcher(key).matches()) {
            return new DiscoveredEndpoint(KnownService.ELASTICSEARCH, null, port, key);
        }
        if (KEYCLOAK_URL.matcher(key).matches()) {
            return new DiscoveredEndpoint(KnownService.KEYCLOAK, null, port, key);
        }

        // Unrecognized dev service exposing a loopback endpoint: expose it generically under a
        // domain derived from the property name, on a dedicated loopback IP at the same port.
        return new DiscoveredEndpoint(null, genericName(key), port, key);
    }

    private static KnownService databaseKind(String url) {
        String u = url.toLowerCase(Locale.ROOT);
        if (u.contains(":postgresql:") || u.contains("postgresql://")) {
            return KnownService.POSTGRES;
        }
        if (u.contains(":sqlserver:")) {
            return KnownService.MSSQL;
        }
        if (u.contains(":mariadb:")) {
            return KnownService.MARIADB;
        }
        if (u.contains(":mysql:")) {
            return KnownService.MYSQL;
        }
        if (u.contains(":oracle:")) {
            return KnownService.ORACLE;
        }
        if (u.contains(":db2:")) {
            return KnownService.DB2;
        }
        return null;
    }

    private static int extractLoopbackPort(String value) {
        Matcher m = LOOPBACK_PORT.matcher(value);
        if (m.find()) {
            int port = Integer.parseInt(m.group(1));
            return port > 0 && port <= 65535 ? port : -1;
        }
        return -1;
    }

    private static int parsePlainPort(String value) {
        try {
            int port = Integer.parseInt(value.trim());
            return port > 0 && port <= 65535 ? port : -1;
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private static String genericName(String key) {
        // quarkus.foo.bar.url -> foo ; foo.url -> foo
        String[] segments = key.split("\\.");
        String segment = segments.length > 1 && segments[0].equals("quarkus") ? segments[1] : segments[0];
        return DiscoveredEndpoint.sanitizeLabel(segment);
    }
}
