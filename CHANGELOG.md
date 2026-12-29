# Changelog

## [6.0.2](https://github.com/roadrunner-server/proxy_ip_parser/compare/v6.0.1...v6.0.2) (2026-12-29)


### Miscellaneous Chores

* **release:** prepare v6.0.2 release ([9d549bc](https://github.com/roadrunner-server/proxy_ip_parser/commit/9d549bcff3a9647a6e488e88d9819fba4c42b269))

## 6.0.1 (2026-12-01)

### 🎯 Core

- 🐛 **IPv6 Forwarded header**: Strip outer brackets from port-less IPv6 addresses in the `Forwarded` header. Keep bracketed host-port values unchanged. See [PR #153](https://github.com/roadrunner-server/proxy_ip_parser/pull/153).
