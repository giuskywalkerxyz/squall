# Changelog

All notable changes to squall are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Initial public release of **squall**, a modern authorized-use multi-vector
  DoS stress tester.
- Traffic vectors: `http1`, `http2` (with `--rapid-reset`, CVE-2023-44487),
  `http3` (QUIC, optional 0-RTT), `syn` (raw IPv4 SYN, checksum-correct),
  `udp` (reflection presets `raw`/`dns`/`ntp`/`memcached`/`cldap`/`ssdp` with
  amplification measurement) and `mixed` (HTTP/1.1 + HTTP/2 + HTTP/3 at once).
- Built-in local lab (`squall lab`) serving HTTP/1.1, HTTP/2, HTTP/3 and a UDP
  echo responder so the tool and its tests never need a third-party target.
- Safety rails: `--authorized` required for non-loopback targets, `--rate` cap,
  `--duration` deadline, clean SIGINT/SIGTERM shutdown.
- Human and JSON (`--json`, `--json-out`) run reports.
- Test suite with unit, integration and end-to-end coverage, a GitHub Actions CI
  workflow (gofmt, vet, build, race tests) and a developer `Makefile`.

[Unreleased]: https://github.com/giuskywalkerxyz/squall
