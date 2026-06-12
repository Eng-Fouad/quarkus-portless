package io.quarkiverse.portless.test;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

import org.jboss.shrinkwrap.api.ShrinkWrap;
import org.jboss.shrinkwrap.api.spec.JavaArchive;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import io.quarkus.test.QuarkusUnitTest;

/**
 * Verifies that Portless also runs in TEST launch mode and routes to the test HTTP port.
 * {@code quarkus.portless.enabled} is set explicitly so the CI guard does not disable it
 * when this suite runs in CI; all system side effects stay disabled.
 */
public class PortlessTestModeTest {

    static {
        System.setProperty("jdk.httpclient.allowRestrictedHeaders", "host");
    }

    @RegisterExtension
    static final QuarkusUnitTest unitTest = new QuarkusUnitTest()
            .setArchiveProducer(() -> ShrinkWrap.create(JavaArchive.class).addClass(PingRoute.class))
            .overrideConfigKey("quarkus.http.test-port", "18281")
            .overrideConfigKey("quarkus.portless.enabled", "true")
            .overrideConfigKey("quarkus.portless.http-port", "18290")
            .overrideConfigKey("quarkus.portless.https-port", "18643")
            .overrideConfigKey("quarkus.portless.hosts.auto-update", "false")
            .overrideConfigKey("quarkus.portless.ca.auto-install", "false")
            .overrideConfigKey("quarkus.portless.state-dir", "target/portless-test-state")
            .overrideConfigKey("quarkus.portless.routes.quarkus", "my-test-mode-app");

    private final HttpClient client = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .build();

    @Test
    public void proxiesToTheTestPortByHostHeader() throws Exception {
        HttpResponse<String> response = client.send(HttpRequest.newBuilder()
                .uri(URI.create("http://127.0.0.1:18290/ping"))
                .header("Host", "my-test-mode-app.localhost")
                .timeout(Duration.ofSeconds(10))
                .build(), HttpResponse.BodyHandlers.ofString());

        assertEquals(200, response.statusCode());
        assertEquals("pong", response.body());
    }
}
