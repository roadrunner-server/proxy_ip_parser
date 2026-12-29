# Changelog

## 6.0.2 (2026-12-29)

### 🎯 Core

- 📦 **Dependencies**: Update OpenTelemetry packages to `v1.48.0`, `go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp` to `v0.73.0`, `golang.org/x/sys` to `v0.51.0`, and the Go toolchain to `go1.27.5`.

## 6.0.1 (2026-12-01)

### 🎯 Core

- 🐛 **IPv6 Forwarded header**: Strip outer brackets from port-less IPv6 addresses in the `Forwarded` header. Keep bracketed host-port values unchanged. See [PR #153](https://github.com/roadrunner-server/proxy_ip_parser/pull/153).
