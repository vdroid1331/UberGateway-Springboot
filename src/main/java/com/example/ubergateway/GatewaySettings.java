package com.example.ubergateway;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.Map;

/** {@code appUrls}: where each web app is served from. No other site may send changes or open a WebSocket. */
@ConfigurationProperties("gateway")
record GatewaySettings(String authUrl, boolean cookieSecure, Map<String, String> appUrls) {
}
