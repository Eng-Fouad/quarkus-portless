package io.quarkiverse.portless.test;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;

import io.vertx.ext.web.Router;

@ApplicationScoped
public class PingRoute {

    void register(@Observes Router router) {
        router.get("/ping").handler(context -> context.response().end("pong"));
    }
}
