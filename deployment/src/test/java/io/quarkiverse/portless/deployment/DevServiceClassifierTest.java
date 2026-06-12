package io.quarkiverse.portless.deployment;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

public class DevServiceClassifierTest {

    @Test
    public void classifiesCommonDevServices() {
        Map<String, String> config = new LinkedHashMap<>();
        config.put("quarkus.datasource.jdbc.url", "jdbc:postgresql://localhost:54321/quarkus?loggerLevel=OFF");
        config.put("quarkus.datasource.reactive.url", "vertx-reactive:postgresql://localhost:54321/quarkus");
        config.put("quarkus.redis.hosts", "redis://localhost:55000");
        config.put("kafka.bootstrap.servers", "PLAINTEXT://localhost:55100");
        config.put("quarkus.oidc.auth-server-url", "http://localhost:55200/realms/quarkus");
        config.put("quarkus.mongodb.connection-string", "mongodb://127.0.0.1:55300");

        List<DiscoveredEndpoint> endpoints = DevServiceClassifier.classify(config);

        assertEquals(5, endpoints.size(), "jdbc + reactive URLs of the same datasource must be deduplicated");
        assertEndpoint(endpoints, KnownService.POSTGRES, 54321);
        assertEndpoint(endpoints, KnownService.REDIS, 55000);
        assertEndpoint(endpoints, KnownService.KAFKA, 55100);
        assertEndpoint(endpoints, KnownService.KEYCLOAK, 55200);
        assertEndpoint(endpoints, KnownService.MONGODB, 55300);
    }

    @Test
    public void classifiesNamedDatasources() {
        Map<String, String> config = Map.of(
                "quarkus.datasource.\"users\".jdbc.url", "jdbc:mysql://localhost:60001/users");

        List<DiscoveredEndpoint> endpoints = DevServiceClassifier.classify(config);

        assertEquals(1, endpoints.size());
        assertEquals(KnownService.MYSQL, endpoints.get(0).service());
        assertEquals("users", endpoints.get(0).name());
        assertEquals("users-mysql.localhost", endpoints.get(0).defaultDomain("localhost"));
    }

    @Test
    public void distinguishesMariadbFromMysql() {
        List<DiscoveredEndpoint> endpoints = DevServiceClassifier.classify(
                Map.of("quarkus.datasource.jdbc.url", "jdbc:mariadb://localhost:60002/db"));
        assertEquals(KnownService.MARIADB, endpoints.get(0).service());
    }

    @Test
    public void fallsBackToGenericEndpointForUnknownServices() {
        List<DiscoveredEndpoint> endpoints = DevServiceClassifier.classify(
                Map.of("quarkus.fancy-service.url", "http://localhost:60100"));

        assertEquals(1, endpoints.size());
        assertNull(endpoints.get(0).service());
        assertEquals("fancy-service", endpoints.get(0).name());
        assertEquals(60100, endpoints.get(0).targetPort());
    }

    @Test
    public void ignoresEntriesWithoutLoopbackEndpoints() {
        assertTrue(DevServiceClassifier.classify(Map.of(
                "quarkus.datasource.username", "quarkus",
                "quarkus.datasource.jdbc.url", "jdbc:h2:mem:test",
                "some.flag", "true")).isEmpty());
    }

    private static void assertEndpoint(List<DiscoveredEndpoint> endpoints, KnownService service, int port) {
        assertTrue(endpoints.stream().anyMatch(e -> e.service() == service && e.targetPort() == port),
                "expected " + service + " on port " + port + " in " + endpoints);
    }
}
