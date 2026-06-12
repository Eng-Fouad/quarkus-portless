package io.quarkiverse.portless.test;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

import org.jboss.shrinkwrap.api.ShrinkWrap;
import org.jboss.shrinkwrap.api.asset.StringAsset;
import org.jboss.shrinkwrap.api.spec.JavaArchive;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import io.quarkus.test.QuarkusDevModeTest;

/**
 * End-to-end test of the proxy in real dev mode, with all system side effects disabled
 * (no hosts file edits, no CA trust installation, certificate state kept under target/).
 * Routing is exercised by sending the Host header directly to the proxy port.
 */
public class PortlessDevModeTest {

    static {
        // Allow the JDK HTTP client to send an explicit Host header
        System.setProperty("jdk.httpclient.allowRestrictedHeaders", "host");
    }

    @RegisterExtension
    static final QuarkusDevModeTest devModeTest = new QuarkusDevModeTest()
            .setArchiveProducer(() -> ShrinkWrap.create(JavaArchive.class)
                    .addClass(PingRoute.class)
                    .addAsResource(new StringAsset(
                            "quarkus.http.port=18081\n"
                                    + "quarkus.portless.http-port=18090\n"
                                    + "quarkus.portless.https-port=18443\n"
                                    + "quarkus.portless.hosts.auto-update=false\n"
                                    + "quarkus.portless.ca.auto-install=false\n"
                                    + "quarkus.portless.state-dir=target/portless-test-state\n"
                                    + "quarkus.portless.routes.quarkus=my-test-app\n"),
                            "application.properties"));

    private final HttpClient client = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .build();

    @Test
    public void proxiesRequestsByHostHeader() throws Exception {
        HttpResponse<String> response = client.send(HttpRequest.newBuilder()
                .uri(URI.create("http://127.0.0.1:18090/ping"))
                .header("Host", "my-test-app.localhost")
                .timeout(Duration.ofSeconds(10))
                .build(), HttpResponse.BodyHandlers.ofString());

        assertEquals(200, response.statusCode());
        assertEquals("pong", response.body());
    }

    @Test
    public void rejectsUnknownHosts() throws Exception {
        HttpResponse<String> response = client.send(HttpRequest.newBuilder()
                .uri(URI.create("http://127.0.0.1:18090/ping"))
                .header("Host", "not-mapped.localhost")
                .timeout(Duration.ofSeconds(10))
                .build(), HttpResponse.BodyHandlers.ofString());

        assertEquals(404, response.statusCode());
    }
}
