# API gateway

The only way into the backend. Built with Spring Cloud Gateway.

Part of a ride-hailing backend built from microservices. [uber-springboot-platform](https://github.com/vdroid1331/uber-springboot-platform) has the overview, the infrastructure and the scripts that start everything.

## What it does

- Each web app has its own path: `/rider`, `/driver` and `/admin`. So `GET /rider/api/v1/booking/1` reaches the booking service as `/api/v1/booking/1`.
- Turns the app's cookies into a bearer token, after checking it. Each app has its own cookies, so signing in to one never affects another.
- Refuses changes from other sites. The `Origin` must be the app's, and the `<app>_csrf` cookie must be repeated in the `X-CSRF-Token` header.
- Removes headers that only it may send, such as `X-App` and `X-Client-Ip`.
- Some paths exist for one app only: `/admin/api/v1/admin` and the live map are not there for riders and drivers.
- `/rider/api/v1/booking/shared/{token}` works without signing in: friends open a shared ride with it. Every other path needs a token.
- Support has one address for all: `/<app>/api/v1/support`. The service checks who may do what.
- Routes only what is listed in `application.yml`. Internal endpoints and the payment webhook answer 404.
- Passes WebSockets through at `/<app>/ws`.

## Settings

| Variable | Default | Purpose |
|---|---|---|
| `RIDER_APP_URL`, `DRIVER_APP_URL`, `ADMIN_APP_URL` | `http://localhost:5173`, `5174`, `5175` | Where each app is served from |
| `AUTH_URL` | `http://localhost:7475` | Where the public keys come from |
| `COOKIE_SECURE` | `true` | Set to `false` only for Safari on `http://localhost` |

## Run

Java 25 and Docker are needed, and [UberSpringboot-Common](https://github.com/vdroid1331/UberSpringboot-Common) cloned next to this folder as `UberCommon`. It finds the services through Eureka.

```bash
./gradlew build
```

builds it and runs the tests. To run it with everything else, use `scripts/start-all.sh` in the platform repo. It listens on port 8080.
