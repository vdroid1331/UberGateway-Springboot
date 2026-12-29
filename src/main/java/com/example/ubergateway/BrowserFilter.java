package com.example.ubergateway;

import com.example.contracts.App;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.http.HttpCookie;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseCookie;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

import java.net.ConnectException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.Set;

/**
 * Turns the cookies of the three web apps into the headers services understand.
 * <ul>
 * <li>Refuses changes from other sites: the origin must be the app's, and the CSRF cookie must be repeated in a header.</li>
 * <li>Checks the access token and passes it on as a bearer token. Services check it again.</li>
 * <li>Removes headers and cookies that only the gateway may send.</li>
 * </ul>
 */
@Component
class BrowserFilter implements WebFilter, Ordered {

    static final String CSRF_HEADER = "X-CSRF-Token";

    private static final Logger log = LoggerFactory.getLogger(BrowserFilter.class);
    private static final Set<HttpMethod> SAFE = Set.of(HttpMethod.GET, HttpMethod.HEAD, HttpMethod.OPTIONS);
    private static final SecureRandom RANDOM = new SecureRandom();

    private final GatewaySettings settings;
    private final ReactiveJwtDecoder decoder;

    BrowserFilter(GatewaySettings settings, ReactiveJwtDecoder decoder) {
        this.settings = settings;
        this.decoder = decoder;
    }

    @Override
    public int getOrder() {
        return Ordered.HIGHEST_PRECEDENCE + 100;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        ServerHttpRequest request = exchange.getRequest();
        String path = request.getPath().value();
        App app = app(path);
        if (app == null) {
            return chain.filter(exchange); // health check, or 404
        }
        boolean change = !SAFE.contains(request.getMethod());
        boolean webSocket = "websocket".equalsIgnoreCase(request.getHeaders().getUpgrade());
        String origin = request.getHeaders().getOrigin();
        if ((change || webSocket) && origin != null && !origin.equals(settings.appUrls().get(app.id()))) {
            return refuse(exchange, HttpStatus.FORBIDDEN, "This site may not do this.");
        }
        String csrf = cookie(request, app.csrfCookie());
        if (csrf == null) {
            exchange.getResponse().addCookie(newCsrfCookie(app));
        }
        if (change && !same(csrf, request.getHeaders().getFirst(CSRF_HEADER))) {
            return refuse(exchange, HttpStatus.FORBIDDEN, "The CSRF token is missing or wrong.");
        }

        String token = cookie(request, app.accessCookie());
        // Auth decides itself what works without a token: signing in must be possible with an expired one
        boolean authPath = path.startsWith(app.path() + "/api/v1/auth/");
        // Whoever got the link to a ride has no account
        boolean open = authPath || request.getMethod() == HttpMethod.GET && path.startsWith("/rider/api/v1/booking/shared/");
        return (token == null ? Mono.just("") : decoder.decode(token).map(jwt -> token).onErrorReturn(BadJwtException.class, ""))
                .flatMap(valid -> valid.isEmpty() && !open
                        ? refuse(exchange, HttpStatus.UNAUTHORIZED, "Sign in to continue.")
                        : chain.filter(forward(exchange, app, valid, authPath)))
                .onErrorResume(ex -> !exchange.getResponse().isCommitted() && isDown(ex), ex -> {
                    log.warn("{} {} failed: {}", request.getMethod(), path, ex.toString());
                    return refuse(exchange, HttpStatus.SERVICE_UNAVAILABLE, "Please try again in a moment.");
                });
    }

    private ServerWebExchange forward(ServerWebExchange exchange, App app, String token, boolean authPath) {
        ServerHttpRequest original = exchange.getRequest();
        String refresh = authPath ? cookie(original, app.refreshCookie()) : null;
        return exchange.mutate().request(request -> request.headers(headers -> {
            headers.remove(HttpHeaders.COOKIE);
            headers.remove(HttpHeaders.AUTHORIZATION);
            headers.remove(CSRF_HEADER);
            headers.set(App.HEADER, app.name());
            headers.remove(App.CLIENT_IP_HEADER);
            if (original.getRemoteAddress() != null) {
                headers.set(App.CLIENT_IP_HEADER, original.getRemoteAddress().getAddress().getHostAddress());
            }
            if (!token.isEmpty()) {
                headers.setBearerAuth(token);
            }
            if (refresh != null) {
                headers.set(HttpHeaders.COOKIE, app.refreshCookie() + "=" + refresh);
            }
        })).build();
    }

    private static App app(String path) {
        for (App app : App.values()) {
            if (path.startsWith(app.path() + "/")) {
                return app;
            }
        }
        return null;
    }

    private static boolean isDown(Throwable ex) {
        for (Throwable cause = ex; cause != null; cause = cause.getCause()) {
            if (cause instanceof ConnectException || cause instanceof org.springframework.security.oauth2.jwt.JwtException) {
                return true; // a service, or auth's public keys, cannot be reached
            }
        }
        return false;
    }

    private static String cookie(ServerHttpRequest request, String name) {
        HttpCookie cookie = request.getCookies().getFirst(name);
        return cookie == null || cookie.getValue().isEmpty() ? null : cookie.getValue();
    }

    private static boolean same(String a, String b) {
        return a != null && b != null && MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
    }

    /** Readable by the app, so it can repeat it in a header. Another site cannot read it. */
    private ResponseCookie newCsrfCookie(App app) {
        byte[] bytes = new byte[24];
        RANDOM.nextBytes(bytes);
        return ResponseCookie.from(app.csrfCookie(), Base64.getUrlEncoder().withoutPadding().encodeToString(bytes))
                .path("/").sameSite("Lax").secure(settings.cookieSecure()).maxAge(Duration.ofDays(30)).build();
    }

    private static Mono<Void> refuse(ServerWebExchange exchange, HttpStatus status, String detail) {
        ServerHttpResponse response = exchange.getResponse();
        response.setStatusCode(status);
        response.getHeaders().setContentType(MediaType.APPLICATION_PROBLEM_JSON);
        String body = "{\"title\":\"%s\",\"status\":%d,\"detail\":\"%s\"}".formatted(status.getReasonPhrase(), status.value(), detail);
        return response.writeWith(Mono.just(response.bufferFactory().wrap(body.getBytes(StandardCharsets.UTF_8))));
    }
}
