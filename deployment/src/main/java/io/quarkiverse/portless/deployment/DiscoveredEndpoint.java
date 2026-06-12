package io.quarkiverse.portless.deployment;

/**
 * A network endpoint discovered from Dev Services config.
 *
 * @param service the known service kind, or {@code null} for a generic endpoint
 * @param name the config name for named instances (e.g. a named datasource), or {@code null} for the default;
 *        for generic endpoints this is the derived display name
 * @param targetPort the actual (usually random) local port the service listens on
 * @param sourceProperty the configuration property the endpoint was discovered from
 */
record DiscoveredEndpoint(KnownService service, String name, int targetPort, String sourceProperty) {

    /**
     * The domain this endpoint is exposed under, before any user route override.
     * Named instances are prefixed with the name using a dash (single DNS label, so the
     * {@code *.tld} wildcard certificate still covers them).
     */
    String defaultDomain(String tld) {
        String base = service != null ? service.id : name;
        if (service != null && name != null && !name.isEmpty()) {
            base = sanitizeLabel(name) + "-" + base;
        }
        return base + "." + tld;
    }

    static String sanitizeLabel(String raw) {
        String label = raw.toLowerCase().replaceAll("[^a-z0-9-]", "-").replaceAll("(^-+)|(-+$)", "");
        return label.isEmpty() ? "service" : label;
    }
}
