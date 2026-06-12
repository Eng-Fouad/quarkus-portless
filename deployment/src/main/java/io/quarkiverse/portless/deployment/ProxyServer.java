package io.quarkiverse.portless.deployment;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import org.jboss.logging.Logger;

import io.vertx.core.Future;
import io.vertx.core.MultiMap;
import io.vertx.core.Promise;
import io.vertx.core.Vertx;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.http.HttpClient;
import io.vertx.core.http.HttpClientRequest;
import io.vertx.core.http.HttpClientResponse;
import io.vertx.core.http.HttpHeaders;
import io.vertx.core.http.HttpServer;
import io.vertx.core.http.HttpServerOptions;
import io.vertx.core.http.HttpServerRequest;
import io.vertx.core.http.HttpServerResponse;
import io.vertx.core.http.ServerWebSocket;
import io.vertx.core.http.WebSocketBase;
import io.vertx.core.http.WebSocketConnectOptions;
import io.vertx.core.net.NetClient;
import io.vertx.core.net.NetServer;
import io.vertx.core.net.NetSocket;
import io.vertx.core.net.PfxOptions;
import io.vertx.core.net.SSLOptions;

/**
 * Host-header HTTP/HTTPS reverse proxy plus raw TCP forwarders on dedicated loopback IPs.
 * <p>
 * Owns its own Vert.x instance: it lives in the augmentation (deployment) classloader and must
 * survive live reloads, so it cannot use the application's Vert.x (which is torn down on reload).
 */
class ProxyServer {

    private static final Logger LOG = Logger.getLogger("io.quarkiverse.portless");

    static final String KEYSTORE_PASSWORD = "changeit";

    private static final Set<String> HOP_BY_HOP_HEADERS = Set.of(
            "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
            "te", "trailer", "transfer-encoding", "upgrade");

    /** A raw TCP forwarder bound to {@code ip:listenPort}, piping to {@code 127.0.0.1:targetPort}. */
    static final class TcpMapping {
        final String domain;
        final String ip;
        final int listenPort;
        volatile int targetPort;

        TcpMapping(String domain, String ip, int listenPort, int targetPort) {
            this.domain = domain;
            this.ip = ip;
            this.listenPort = listenPort;
            this.targetPort = targetPort;
        }

        String key() {
            return ip + ":" + listenPort;
        }
    }

    private final Vertx vertx;
    private final int httpPort;
    private final int httpsPort;
    private final Map<String, Integer> httpMappings = new ConcurrentHashMap<>();
    private final Map<String, TcpMapping> tcpMappings = new ConcurrentHashMap<>();
    private final Map<String, NetServer> tcpServers = new ConcurrentHashMap<>();

    private HttpServer httpServer;
    private HttpServer httpsServer;
    private HttpClient httpClient;
    private NetClient netClient;

    ProxyServer(int httpPort, int httpsPort) {
        this.vertx = Vertx.vertx();
        this.httpPort = httpPort;
        this.httpsPort = httpsPort;
    }

    boolean matchesPorts(int httpPort, int httpsPort) {
        return this.httpPort == httpPort && this.httpsPort == httpsPort;
    }

    void setHttpMappings(Map<String, Integer> mappings) {
        Map<String, Integer> normalized = new ConcurrentHashMap<>();
        mappings.forEach((domain, port) -> normalized.put(domain.toLowerCase(Locale.ROOT), port));
        httpMappings.keySet().retainAll(normalized.keySet());
        httpMappings.putAll(normalized);
    }

    /**
     * Brings the running TCP forwarders in sync with the wanted mappings: new listeners are started,
     * target ports of existing ones are updated in place, and listeners no longer wanted are closed.
     */
    void syncTcpMappings(List<TcpMapping> wanted) {
        Set<String> wantedKeys = new java.util.HashSet<>();
        for (TcpMapping mapping : wanted) {
            wantedKeys.add(mapping.key());
            TcpMapping existing = tcpMappings.get(mapping.key());
            if (existing != null) {
                if (existing.targetPort != mapping.targetPort) {
                    existing.targetPort = mapping.targetPort;
                    LOG.infof("TCP route '%s' (%s:%d) now targets 127.0.0.1:%d",
                            mapping.domain, mapping.ip, mapping.listenPort, mapping.targetPort);
                }
            } else {
                tcpMappings.put(mapping.key(), mapping);
                if (netClient != null) {
                    startTcpListener(mapping, null);
                }
            }
        }
        for (Map.Entry<String, TcpMapping> entry : tcpMappings.entrySet()) {
            if (!wantedKeys.contains(entry.getKey())) {
                tcpMappings.remove(entry.getKey());
                NetServer server = tcpServers.remove(entry.getKey());
                if (server != null) {
                    server.close();
                    LOG.infof("Stopped TCP route '%s' (%s)", entry.getValue().domain, entry.getKey());
                }
            }
        }
    }

    void start(byte[] keystoreBytes) throws Exception {
        this.httpClient = vertx.createHttpClient();
        this.netClient = vertx.createNetClient();

        CountDownLatch latch = new CountDownLatch(2 + tcpMappings.size());

        this.httpServer = vertx.createHttpServer();
        setupHttpHandlers(httpServer);
        httpServer.listen(httpPort, "127.0.0.1").onComplete(ar -> {
            if (ar.succeeded()) {
                LOG.infof("HTTP proxy listening on 127.0.0.1:%d", httpPort);
            } else {
                LOG.warnf("Failed to start HTTP proxy on port %d: %s (ports below 1024 may require elevated privileges)",
                        httpPort, ar.cause().getMessage());
            }
            latch.countDown();
        });

        HttpServerOptions httpsOptions = new HttpServerOptions()
                .setSsl(true)
                .setPfxKeyCertOptions(new PfxOptions()
                        .setValue(Buffer.buffer(keystoreBytes))
                        .setPassword(KEYSTORE_PASSWORD));
        this.httpsServer = vertx.createHttpServer(httpsOptions);
        setupHttpHandlers(httpsServer);
        httpsServer.listen(httpsPort, "127.0.0.1").onComplete(ar -> {
            if (ar.succeeded()) {
                LOG.infof("HTTPS proxy listening on 127.0.0.1:%d", httpsPort);
            } else {
                LOG.warnf("Failed to start HTTPS proxy on port %d: %s (ports below 1024 may require elevated privileges)",
                        httpsPort, ar.cause().getMessage());
            }
            latch.countDown();
        });

        for (TcpMapping mapping : tcpMappings.values()) {
            startTcpListener(mapping, latch);
        }

        if (!latch.await(10, TimeUnit.SECONDS)) {
            LOG.warn("Timed out waiting for proxy listeners to start");
        }
    }

    /** Hot-swaps the TLS certificate of the HTTPS listener (used when the SAN set changes on live reload). */
    void updateKeystore(byte[] keystoreBytes) {
        if (httpsServer == null) {
            return;
        }
        httpsServer.updateSSLOptions(new SSLOptions()
                .setKeyCertOptions(new PfxOptions()
                        .setValue(Buffer.buffer(keystoreBytes))
                        .setPassword(KEYSTORE_PASSWORD)))
                .onComplete(ar -> {
                    if (ar.succeeded()) {
                        LOG.info("Updated HTTPS proxy certificate");
                    } else {
                        LOG.warnf("Failed to update HTTPS proxy certificate: %s", ar.cause().getMessage());
                    }
                });
    }

    private void startTcpListener(TcpMapping mapping, CountDownLatch latch) {
        NetServer server = vertx.createNetServer();
        server.connectHandler(socket -> {
            netClient.connect(mapping.targetPort, "127.0.0.1").onComplete(ar -> {
                if (ar.succeeded()) {
                    NetSocket target = ar.result();
                    socket.pipeTo(target);
                    target.pipeTo(socket);
                } else {
                    socket.close();
                }
            });
        });
        server.listen(mapping.listenPort, mapping.ip).onComplete(ar -> {
            if (ar.succeeded()) {
                LOG.infof("TCP route '%s' listening on %s:%d -> 127.0.0.1:%d",
                        mapping.domain, mapping.ip, mapping.listenPort, mapping.targetPort);
            } else {
                LOG.warnf("Failed to start TCP route '%s' on %s:%d: %s",
                        mapping.domain, mapping.ip, mapping.listenPort, ar.cause().getMessage());
            }
            if (latch != null) {
                latch.countDown();
            }
        });
        tcpServers.put(mapping.key(), server);
    }

    private void setupHttpHandlers(HttpServer server) {
        server.requestHandler(req -> {
            String host = hostOf(req.host());
            if (host == null) {
                req.response().setStatusCode(400).end("Missing Host header");
                return;
            }
            Integer targetPort = lookupHttpTarget(host);
            if (targetPort == null) {
                req.response().setStatusCode(404).end("No Portless route for host: " + host);
                return;
            }
            req.pause();
            httpClient.request(req.method(), targetPort, "127.0.0.1", req.uri()).onComplete(ar -> {
                if (ar.failed()) {
                    respondBadGateway(req, ar.cause());
                    return;
                }
                HttpClientRequest clientReq = ar.result();
                copyRequestHeaders(req, clientReq, targetPort);
                clientReq.send(req).onComplete(resAr -> {
                    if (resAr.failed()) {
                        respondBadGateway(req, resAr.cause());
                        return;
                    }
                    HttpClientResponse clientRes = resAr.result();
                    HttpServerResponse response = req.response();
                    response.setStatusCode(clientRes.statusCode());
                    copyHeaders(clientRes.headers(), response.headers());
                    if (!response.headers().contains(HttpHeaders.CONTENT_LENGTH)) {
                        response.setChunked(true);
                    }
                    // Stop pulling from the backend when the client goes away mid-response
                    response.closeHandler(v -> clientRes.request().reset());
                    relayBody(clientRes, response);
                });
            });
        });

        server.webSocketHandler(ws -> {
            String host = hostOf(ws.host());
            Integer targetPort = host != null ? lookupHttpTarget(host) : null;
            if (targetPort == null) {
                ws.reject();
                return;
            }
            Promise<Integer> handshake = Promise.promise();
            ws.setHandshake(handshake.future());

            WebSocketConnectOptions options = new WebSocketConnectOptions()
                    .setHost("127.0.0.1")
                    .setPort(targetPort)
                    .setURI(ws.uri())
                    .setAllowOriginHeader(false);
            for (Map.Entry<String, String> header : ws.headers()) {
                String name = header.getKey().toLowerCase(Locale.ROOT);
                if (HOP_BY_HOP_HEADERS.contains(name) || name.startsWith("sec-websocket-")
                        || name.equals("host") || name.equals("origin")) {
                    continue;
                }
                options.addHeader(header.getKey(), header.getValue());
            }
            String subProtocols = ws.headers().get("Sec-WebSocket-Protocol");
            if (subProtocols != null) {
                for (String protocol : subProtocols.split(",")) {
                    options.addSubProtocol(protocol.trim());
                }
            }

            httpClient.webSocket(options).onComplete(ar -> {
                if (ar.failed()) {
                    handshake.complete(502);
                    return;
                }
                WebSocketBase target = ar.result();
                handshake.future().onComplete(hs -> {
                    if (hs.failed()) {
                        target.close();
                        return;
                    }
                    relayFrames(ws, target);
                    relayFrames(target, ws);
                });
                handshake.complete(101);
            });
        });
    }

    private void respondBadGateway(HttpServerRequest req, Throwable cause) {
        try {
            if (!req.response().ended() && !req.response().closed()) {
                req.response().setStatusCode(502).end("Portless proxy error: " + cause.getMessage());
            }
        } catch (IllegalStateException headersAlreadySent) {
            // response already streaming or client gone; nothing sensible left to send
        }
    }

    /**
     * Streams the backend response body to the client with backpressure. Unlike {@code pipeTo},
     * this tolerates the client aborting mid-response (browsers cancel requests on navigation):
     * a Vert.x response that was reset throws {@code IllegalStateException} on any further access.
     */
    private static void relayBody(HttpClientResponse source, HttpServerResponse destination) {
        source.handler(chunk -> {
            if (destination.ended() || destination.closed()) {
                return;
            }
            try {
                destination.write(chunk);
                if (destination.writeQueueFull()) {
                    source.pause();
                    destination.drainHandler(v -> source.resume());
                }
            } catch (IllegalStateException clientGone) {
                // the response closeHandler resets the backend request
            }
        });
        source.endHandler(v -> {
            try {
                if (!destination.ended()) {
                    destination.end();
                }
            } catch (IllegalStateException ignored) {
            }
        });
        source.exceptionHandler(t -> {
            try {
                if (!destination.ended()) {
                    // backend died mid-body: kill the client connection rather than sending a truncated
                    // body that looks complete
                    destination.reset();
                }
            } catch (IllegalStateException ignored) {
            }
        });
    }

    private void copyRequestHeaders(HttpServerRequest req, HttpClientRequest clientReq, int targetPort) {
        copyHeaders(req.headers(), clientReq.headers());
        String originalHost = req.headers().get(HttpHeaders.HOST);
        if (originalHost != null) {
            clientReq.headers().set("X-Forwarded-Host", originalHost);
        }
        clientReq.headers().set("X-Forwarded-Proto", req.scheme() != null ? req.scheme() : "http");
        if (req.remoteAddress() != null && req.remoteAddress().hostAddress() != null) {
            clientReq.headers().set("X-Forwarded-For", req.remoteAddress().hostAddress());
        }
        clientReq.headers().set(HttpHeaders.HOST, "localhost:" + targetPort);

        // The Quarkus Dev UI rejects cross-origin requests (DevUICORSFilter). Requests arriving through a
        // Portless domain are same-machine traffic, so rewrite Origin/Referer to the backend's own origin —
        // but ONLY when they already point at a Portless-managed domain. Rewriting a foreign Origin
        // (e.g. a drive-by page on the internet) would defeat the Dev UI's CSRF protection.
        String origin = req.headers().get(HttpHeaders.ORIGIN);
        if (origin != null && isPortlessOrigin(origin)) {
            clientReq.headers().set(HttpHeaders.ORIGIN, "http://localhost:" + targetPort);
        }
        String referer = req.headers().get("Referer");
        if (referer != null && isPortlessOrigin(referer)) {
            try {
                URI refererUri = URI.create(referer);
                String pathAndQuery = (refererUri.getRawPath() != null ? refererUri.getRawPath() : "/")
                        + (refererUri.getRawQuery() != null ? "?" + refererUri.getRawQuery() : "");
                clientReq.headers().set("Referer", "http://localhost:" + targetPort + pathAndQuery);
            } catch (IllegalArgumentException ignored) {
                // unparseable Referer: forward as-is
            }
        }
    }

    private boolean isPortlessOrigin(String url) {
        try {
            String host = URI.create(url).getHost();
            return host != null && lookupHttpTarget(host.toLowerCase(Locale.ROOT)) != null;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static void copyHeaders(MultiMap source, MultiMap destination) {
        for (Map.Entry<String, String> header : source) {
            if (!HOP_BY_HOP_HEADERS.contains(header.getKey().toLowerCase(Locale.ROOT))) {
                destination.add(header.getKey(), header.getValue());
            }
        }
    }

    private static void relayFrames(WebSocketBase from, WebSocketBase to) {
        from.frameHandler(frame -> {
            // Close frames are propagated by the close handler below; forwarding them here too
            // races with the teardown of the other side.
            if (frame.isClose() || to.isClosed()) {
                return;
            }
            // The two sockets live on different event loops, so the other side can close between
            // the isClosed() check and the write; closed sockets throw IllegalStateException.
            try {
                to.writeFrame(frame);
                if (to.writeQueueFull()) {
                    from.pause();
                    to.drainHandler(v -> from.resume());
                }
            } catch (IllegalStateException closedConcurrently) {
                // teardown is handled by the close handler
            }
        });
        from.closeHandler(v -> safeClose(to));
        from.exceptionHandler(t -> safeClose(to));
    }

    private static void safeClose(WebSocketBase webSocket) {
        try {
            if (!webSocket.isClosed()) {
                webSocket.close();
            }
        } catch (IllegalStateException alreadyClosed) {
            // closed by the other event loop in the meantime
        }
    }

    private static String hostOf(String hostHeader) {
        if (hostHeader == null || hostHeader.isEmpty()) {
            return null;
        }
        int colon = hostHeader.indexOf(':');
        String host = colon >= 0 ? hostHeader.substring(0, colon) : hostHeader;
        return host.isEmpty() ? null : host.toLowerCase(Locale.ROOT);
    }

    private Integer lookupHttpTarget(String host) {
        Integer direct = httpMappings.get(host);
        if (direct != null) {
            return direct;
        }
        for (Map.Entry<String, Integer> entry : httpMappings.entrySet()) {
            String pattern = entry.getKey();
            if (pattern.startsWith("*.") && host.endsWith(pattern.substring(1))) {
                return entry.getValue();
            }
        }
        return null;
    }

    void stop() {
        LOG.info("Stopping Portless proxy");
        List<Future<?>> closing = new ArrayList<>();
        if (httpServer != null) {
            closing.add(httpServer.close());
        }
        if (httpsServer != null) {
            closing.add(httpsServer.close());
        }
        for (NetServer tcpServer : tcpServers.values()) {
            closing.add(tcpServer.close());
        }
        tcpServers.clear();
        tcpMappings.clear();
        try {
            Future.join(closing).toCompletionStage().toCompletableFuture().get(5, TimeUnit.SECONDS);
        } catch (Exception e) {
            LOG.debugf("Error while closing proxy listeners: %s", e.getMessage());
        }
        vertx.close();
    }
}
