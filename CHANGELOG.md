# Changelog

## 6.0.1 (2026-12-01)

### 🎯 Core

- 🐛 **IPv6 Forwarded header**: Strip outer brackets from port-less IPv6 addresses in the `Forwarded` header. Keep bracketed host-port values unchanged. See [PR #153](https://github.com/roadrunner-server/proxy_ip_parser/pull/153).
