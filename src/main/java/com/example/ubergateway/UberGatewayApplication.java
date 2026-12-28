package com.example.ubergateway;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class UberGatewayApplication {

    public static void main(String[] args) {
        SpringApplication.run(UberGatewayApplication.class, args);
    }
}
