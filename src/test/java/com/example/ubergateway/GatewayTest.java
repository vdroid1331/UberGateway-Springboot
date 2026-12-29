package com.example.ubergateway;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import reactor.core.publisher.Mono;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.WebSocket;
import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.when;

/** The service behind the gateway answers with the request it received. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class GatewayTest {

    private static final String RIDER_APP = "http://localhost:5173";
    private static final HttpServer service = service();
    private static final HttpClient client = HttpClient.newHttpClient();

    @LocalServerPort
    private int port;
    @MockitoBean
    private ReactiveJwtDecoder decoder;

    private static HttpServer service() {
        try {
            HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
            server.createContext("/", exchange -> {
                StringBuilder seen = new StringBuilder(exchange.getRequestURI() + "\n");
                exchange.getRequestHeaders().forEach((name, values) -> values.forEach(value -> seen.append(name.toLowerCase()).append(": ").append(value).append('\n')));
                byte[] body = seen.toString().getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().add("Set-Cookie", "from=service");
                exchange.sendResponseHeaders(200, body.length);
                exchange.getResponseBody().write(body);
                exchange.close();
            });
            server.start();
            return server;
        } catch (IOException ex) {
            throw new IllegalStateException(ex);
        }
    }

    @DynamicPropertySource
    static void instances(DynamicPropertyRegistry registry) throws IOException {
        String up = "http://localhost:" + service.getAddress().getPort();
        registry.add("spring.cloud.discovery.client.simple.instances.UberBookingService[0].uri", () -> up);
        registry.add("spring.cloud.discovery.client.simple.instances.UberAuthService[0].uri", () -> up);
        registry.add("spring.cloud.discovery.client.simple.instances.UberSocketServer[0].uri", () -> up);
        int unused;
        try (ServerSocket socket = new ServerSocket(0)) {
            unused = socket.getLocalPort();
        }
        registry.add("spring.cloud.discovery.client.simple.instances.UberReviewService[0].uri", () -> "http://localhost:" + unused);
    }

    @AfterAll
    static void stop() {
        service.stop(0);
    }

    @BeforeEach
    void tokens() {
        when(decoder.decode("good")).thenReturn(Mono.just(Jwt.withTokenValue("good").header("alg", "RS256").subject("7").build()));
        when(decoder.decode("expired")).thenReturn(Mono.error(new BadJwtException("expired")));
        when(decoder.decode("nokeys")).thenReturn(Mono.error(new JwtException("auth is down")));
    }

    private HttpResponse<String> send(String method, String path, String... headers) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + path)).method(method, HttpRequest.BodyPublishers.noBody());
        if (headers.length > 0) {
            request.headers(headers);
        }
        return client.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void passesTheTokenOnAndRemovesWhatOnlyTheGatewayMaySend() throws Exception {
        var response = send("GET", "/rider/api/v1/booking/1", "Cookie", "rider_access=good; rider_refresh=secret; other=x",
                "Authorization", "Bearer forged", "X-App", "ADMIN", "X-Client-Ip", "6.6.6.6");
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).startsWith("/api/v1/booking/1\n").contains("authorization: Bearer good", "x-app: RIDER", "x-client-ip: 127.0.0.1")
                .doesNotContain("forged", "ADMIN", "6.6.6.6", "secret", "cookie");
        assertThat(response.headers().allValues("Set-Cookie")).hasSize(2).anyMatch(c -> c.equals("from=service"))
                .anyMatch(c -> c.startsWith("rider_csrf=") && c.contains("SameSite=Lax") && !c.contains("HttpOnly"));
    }

    @Test
    void refusesMissingAndExpiredTokensAndTokensOfAnotherApp() throws Exception {
        assertThat(send("GET", "/rider/api/v1/booking/1").statusCode()).isEqualTo(401);
        assertThat(send("GET", "/rider/api/v1/booking/1", "Cookie", "rider_access=expired").statusCode()).isEqualTo(401);
        assertThat(send("GET", "/driver/api/v1/booking/1", "Cookie", "rider_access=good").statusCode()).isEqualTo(401);
        assertThat(send("GET", "/rider/api/v1/booking/1", "Authorization", "Bearer good").statusCode()).isEqualTo(401);
    }

    @Test
    void changesNeedTheCsrfTokenAndTheRightOrigin() throws Exception {
        String cookies = "rider_access=good; rider_csrf=abc";
        assertThat(send("POST", "/rider/api/v1/booking", "Cookie", cookies).statusCode()).isEqualTo(403);
        assertThat(send("POST", "/rider/api/v1/booking", "Cookie", cookies, "X-CSRF-Token", "wrong").statusCode()).isEqualTo(403);
        assertThat(send("POST", "/rider/api/v1/booking", "Cookie", "rider_access=good", "X-CSRF-Token", "abc").statusCode()).isEqualTo(403);
        assertThat(send("POST", "/rider/api/v1/booking", "Cookie", cookies, "X-CSRF-Token", "abc", "Origin", "https://evil.example").statusCode()).isEqualTo(403);
        assertThat(send("POST", "/rider/api/v1/booking", "Cookie", cookies, "X-CSRF-Token", "abc", "Origin", RIDER_APP).statusCode()).isEqualTo(200);
    }

    private void openWebSocket(String origin) {
        client.newWebSocketBuilder().header("Origin", origin).header("Cookie", "rider_access=good")
                .buildAsync(URI.create("ws://localhost:" + port + "/rider/ws"), new WebSocket.Listener() { }).join().abort();
    }

    @Test
    void onlyTheAppItselfOpensAWebSocket() {
        assertThatCode(() -> openWebSocket(RIDER_APP)).doesNotThrowAnyException();
        assertThatThrownBy(() -> openWebSocket("http://localhost:5174")).hasRootCauseMessage("Unexpected HTTP response status code 403");
        assertThatThrownBy(() -> openWebSocket("https://evil.example")).hasRootCauseMessage("Unexpected HTTP response status code 403");
    }

    @Test
    void refreshingWorksWithAnExpiredAccessToken() throws Exception {
        var response = send("POST", "/rider/api/v1/auth/refresh", "Cookie", "rider_access=expired; rider_refresh=secret; rider_csrf=abc", "X-CSRF-Token", "abc");
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).contains("cookie: rider_refresh=secret").doesNotContain("authorization", "expired", "abc");
    }

    @Test
    void aSharedRideNeedsNoAccount() throws Exception {
        assertThat(send("GET", "/rider/api/v1/booking/shared/abc").statusCode()).isEqualTo(200);
        assertThat(send("GET", "/rider/api/v1/booking/shared/abc", "Cookie", "rider_access=expired").body()).doesNotContain("authorization");
        assertThat(send("GET", "/driver/api/v1/booking/shared/abc").statusCode()).isEqualTo(401);
        assertThat(send("GET", "/rider/api/v1/booking/sharedx").statusCode()).isEqualTo(401);
        assertThat(send("POST", "/rider/api/v1/booking/shared/abc", "Cookie", "rider_csrf=abc", "X-CSRF-Token", "abc").statusCode()).isEqualTo(401);
        assertThat(send("GET", "/rider/api/v1/booking/shared/%2e%2e/1").body()).doesNotContain("authorization"); // no way in without a token
    }

    @Test
    void internalPathsAreNotRouted() throws Exception {
        for (String path : new String[]{"/rider/internal/token", "/rider/api/socket/newride", "/rider/api/location/nearby/drivers",
                "/rider/actuator/health", "/rider/api/location/live", "/rider/api/v1/admin/overview", "/rider/v3/api-docs", "/api/v1/booking/1", "/internal/token"}) {
            assertThat(send("GET", path, "Cookie", "rider_access=good").statusCode()).as(path).isEqualTo(404);
        }
    }

    @Test
    void saysSoWhenAServiceIsDown() throws Exception {
        assertThat(send("GET", "/rider/api/v1/reviews", "Cookie", "rider_access=good").statusCode()).isEqualTo(503);
        assertThat(send("GET", "/rider/api/v1/riders/me", "Cookie", "rider_access=good").statusCode()).isEqualTo(503);
        assertThat(send("GET", "/driver/api/v1/support/chat", "Cookie", "driver_access=good").statusCode()).isEqualTo(503);
        assertThat(send("GET", "/admin/api/v1/admin/overview", "Cookie", "admin_access=good").statusCode()).isEqualTo(503);
        assertThat(send("GET", "/admin/api/location/live/demand", "Cookie", "admin_access=good").statusCode()).isEqualTo(503);
        assertThat(send("GET", "/rider/api/v1/businesses/me", "Cookie", "rider_access=good").statusCode()).isEqualTo(503);
        assertThat(send("GET", "/admin/api/location/live/count", "Cookie", "admin_access=good").statusCode()).isEqualTo(404); // for services only
        assertThat(send("GET", "/rider/api/v1/booking/1", "Cookie", "rider_access=nokeys").statusCode()).isEqualTo(503);
    }
}
