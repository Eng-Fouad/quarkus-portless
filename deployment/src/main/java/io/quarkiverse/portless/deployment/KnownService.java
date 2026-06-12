package io.quarkiverse.portless.deployment;

import java.util.Locale;

/**
 * Catalog of Dev Services Portless knows how to expose.
 * <p>
 * TCP services get a dedicated loopback IP and listen on the protocol's <em>native default port</em>
 * (e.g. {@code postgres.localhost:5432}, {@code mssql.localhost:1433}) so standard clients connect with
 * no port flag at all. HTTP services are multiplexed on the shared proxy ports (80/443 by default) using
 * the request's Host header.
 */
enum KnownService {

    QUARKUS("quarkus", Kind.HTTP, -1, null),
    POSTGRES("postgres", Kind.TCP, 5432, "127.0.0.2", "postgresql"),
    MSSQL("mssql", Kind.TCP, 1433, "127.0.0.3", "sqlserver"),
    MYSQL("mysql", Kind.TCP, 3306, "127.0.0.4"),
    MARIADB("mariadb", Kind.TCP, 3306, "127.0.0.5"),
    ORACLE("oracle", Kind.TCP, 1521, "127.0.0.6"),
    REDIS("redis", Kind.TCP, 6379, "127.0.0.7"),
    MONGODB("mongodb", Kind.TCP, 27017, "127.0.0.8", "mongo"),
    KAFKA("kafka", Kind.TCP, 9092, "127.0.0.9"),
    ELASTICSEARCH("elasticsearch", Kind.TCP, 9200, "127.0.0.10", "elastic"),
    RABBITMQ("rabbitmq", Kind.TCP, 5672, "127.0.0.11", "amqp"),
    DB2("db2", Kind.TCP, 50000, "127.0.0.12"),
    KEYCLOAK("keycloak", Kind.HTTP, -1, null);

    enum Kind {
        HTTP,
        TCP
    }

    final String id;
    final Kind kind;
    final int defaultPort;
    final String loopbackIp;
    final String[] aliases;

    KnownService(String id, Kind kind, int defaultPort, String loopbackIp, String... aliases) {
        this.id = id;
        this.kind = kind;
        this.defaultPort = defaultPort;
        this.loopbackIp = loopbackIp;
        this.aliases = aliases;
    }

    String defaultDomain(String tld) {
        return id + "." + tld;
    }

    static KnownService fromRouteKey(String key) {
        String k = key.toLowerCase(Locale.ROOT);
        for (KnownService s : values()) {
            if (s.id.equals(k)) {
                return s;
            }
            for (String alias : s.aliases) {
                if (alias.equals(k)) {
                    return s;
                }
            }
        }
        return null;
    }
}
