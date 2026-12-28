<p align="center">
  <a href="https://github.com/giuskywalkerxyz/squall">
    <img src="docs/brand/squall-banner.png" alt="root@giuskywalker — squall · Modern multi-vector DoS stress tester" width="100%">
  </a>
</p>

# squall

**A modern, authorized-use multi-vector DoS stress tester in a single Go binary.**

[![CI](https://github.com/giuskywalkerxyz/squall/actions/workflows/ci.yml/badge.svg?branch=main&style=flat-square)](https://github.com/giuskywalkerxyz/squall/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-v0.1.0-05090b?style=flat-square&logo=github&logoColor=ff4a5f)](https://github.com/giuskywalkerxyz/squall/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-05090b?style=flat-square&logo=opensourceinitiative&logoColor=3ddc84)](LICENSE)
[![Go](https://img.shields.io/badge/go-1.27%2B-05090b?style=flat-square&logo=go&logoColor=8ff5df)](https://go.dev/)
[![Website](https://img.shields.io/badge/giullianoamaral.com-05090b?style=flat-square&logo=googlechrome&logoColor=3ddc84)](https://giullianoamaral.com)

<p align="center">
  <img src="https://img.shields.io/badge/http3-QUIC%200--RTT-05090b?style=flat-square&labelColor=05090b&color=8ff5df" alt="http3 — QUIC 0-RTT">
  <img src="https://img.shields.io/badge/http2-rapid%20reset-05090b?style=flat-square&labelColor=05090b&color=ff4a5f" alt="http2 — rapid reset">
  <img src="https://img.shields.io/badge/http1-keep--alive-05090b?style=flat-square&labelColor=05090b&color=3ddc84" alt="http1 — keep-alive">
  <img src="https://img.shields.io/badge/mixed-h1%2Bh2%2Bh3-05090b?style=flat-square&labelColor=05090b&color=ff2bd6" alt="mixed — h1+h2+h3">
  <img src="https://img.shields.io/badge/syn-raw%20flood-05090b?style=flat-square&labelColor=05090b&color=ff9254" alt="syn — raw flood">
  <img src="https://img.shields.io/badge/udp-amplification-05090b?style=flat-square&labelColor=05090b&color=e8f24a" alt="udp — amplification">
</p>

<img src="docs/brand/gust.svg" alt="" width="100%">

```text
   ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~>
  ███████╗   ██████╗   ██╗   ██╗   █████╗   ██╗       ██╗
  ██╔════╝  ██╔═══██╗  ██║   ██║  ██╔══██╗  ██║       ██║
  ███████╗  ██║   ██║  ██║   ██║  ███████║  ██║       ██║
  ╚════██║  ██║▄▄ ██║  ██║   ██║  ██╔══██║  ██║       ██║
  ███████║  ╚██████╔╝  ╚██████╔╝  ██║  ██║  ███████╗  ███████╗
  ╚══════╝   ╚══▀▀═╝    ╚═════╝   ╚═╝  ╚═╝  ╚══════╝  ╚══════╝
   ~~~ GET ~~ 0-RTT ~~ RST ~~ SYN ~~ UDP×512 ~~~~~~~~~~~~~~~~~~>
  root@giuskywalker:~# a sudden, violent gust of packets
```

`squall` (noun: a sudden, violent gust of wind) throws today's highest-impact denial-of-service
techniques at a target **you own or are authorized to test**, then tells you exactly what happened:
throughput, latency percentiles, status classes, error counts and (for UDP) amplification.

It ships with its own local **lab target** so you can try every vector without touching a third
party.

```console
root@giuskywalker:~# squall http3 --target https://127.0.0.1:18443 --insecure --duration 2s
squall 0.1.0 — http3 → https://127.0.0.1:18443

  duration        2.00s
  sent            388 requests (193.9 req/s)
  responses       388
  errors          0
  success rate    100.00%
  bytes sent      27.9 KB (0.11 Mbps)
  bytes received  1.2 KB (0.00 Mbps)
  latency (ms)    p50=2.22  p90=16.54  p95=20.68  p99=32.31  max=55.57
  status classes  2xx=388
```

*(real loopback run against `squall lab`)*

---

## Vectors — the newest and most impactful techniques

| Vector | Technique | Why it matters |
|---|---|---|
| `http3` | **HTTP/3 over QUIC** with **0-RTT** on resumed sessions | The newest HTTP generation: one QUIC connection multiplexes many streams, TLS 1.3 is built in, and 0-RTT lets repeated requests ride the first flight. |
| `http2 --rapid-reset` | **HTTP/2 Rapid Reset** (CVE-2023-44487) | Send `HEADERS`, immediately `RST_STREAM(CANCEL)`. The server creates and tears down a stream per request — the pattern behind the record-breaking 2023 DDoS waves. `squall` speaks raw HTTP/2 frames for this. |
| `http2` | HTTP/2 over TLS (ALPN `h2`) | Standard multiplexed request flood with keep-alive connections. |
| `http1` | HTTP/1.1 keep-alive flood over plaintext or TLS | The baseline: high concurrency, optional cache-busting query string, custom method/headers/body. |
| `mixed` | HTTP/1.1 + HTTP/2 + HTTP/3 at once | One run exercises all three application-layer stacks against the same HTTPS endpoint; totals are aggregated. |
| `syn` | Raw IPv4 TCP **SYN flood** with optional source-IP spoofing | Kernel-bypass packets built byte-for-byte (IP + TCP headers, correct checksums) on a raw socket. Needs root / `CAP_NET_RAW`. |
| `udp` | UDP datagram flood with **reflection presets** | `raw`, `dns`, `ntp` (mode-7 MONLIST), `memcached` (`stats`), `cldap` (rootDSE), `ssdp` (M-SEARCH). Measures replies so the report shows the observed amplification ratio. |

---

## Install

Requires **Go 1.27+** (no cgo, no runtime dependencies).

```bash
# from source
git clone https://github.com/giuskywalkerxyz/squall.git && cd squall
go build -o squall .

# or install straight from the module proxy
go install github.com/giuskywalkerxyz/squall@latest
```

Or grab a prebuilt binary from [Releases](https://github.com/giuskywalkerxyz/squall/releases).

---

## Quick start (local lab, no third party)

The lab starts four loopback responders: plaintext HTTP/1.1, TLS (HTTP/2 + HTTP/1.1), HTTP/3 over
QUIC on the same port, and a UDP echo responder.

```bash
# terminal 1 — start the lab (explicit ports avoid clashes with anything already on 8080/5353)
./squall lab --http1-addr 127.0.0.1:18080 --tls-addr 127.0.0.1:18443 --udp-addr 127.0.0.1:15353
```

```bash
# terminal 2 — run vectors against it
./squall http1 --target http://127.0.0.1:18080 --duration 3s --workers 8 --cache-bust
./squall http2 --target https://127.0.0.1:18443 --insecure --duration 3s
./squall http2 --target https://127.0.0.1:18443 --insecure --rapid-reset --duration 3s --workers 4
./squall http3 --target https://127.0.0.1:18443 --insecure --duration 3s
./squall mixed --target https://127.0.0.1:18443 --insecure --duration 3s --workers 12
./squall udp   --target 127.0.0.1:15353 --duration 3s --rate 500
./squall udp   --target 127.0.0.1:15353 --preset dns --duration 3s --rate 100

# see what the lab received
curl -s http://127.0.0.1:18080/__lab/stats
# {"http1":{"requests":372,"bytes":1116},"tls":{"requests":1239,"bytes":3717},"http3":{"requests":547,"bytes":1641},"udp":{"packets":621,"bytes":137790}}
```

`squall lab` with no flags listens on `127.0.0.1:8080` (HTTP/1.1), `127.0.0.1:8443` (TLS +
HTTP/3) and `127.0.0.1:5353` (UDP echo). If one of those is busy on your machine, pass explicit
ports or `:0` for an ephemeral port (the printed summary shows what was bound). The lab uses a
self-signed certificate, hence `--insecure` on the client side.

### SYN vector

```bash
sudo ./squall syn --target 127.0.0.1:18443 --duration 5s            # random spoofed source IPs
sudo ./squall syn --target 127.0.0.1:18443 --spoof=false --source-ip 127.0.0.1
```

Without root the run exits `1` with `syn vector requires root (raw socket): operation not permitted`
after printing an empty report.

---

## Usage

```
squall <vector> [flags]     run a traffic vector (http1, http2, http3, mixed, syn, udp)
squall lab [flags]          start the built-in local lab target until Ctrl-C
squall vectors              list the available vectors
squall version              print the version
squall help [command]       show help (or a command's flags, e.g. `squall help http2`)
```

### Common flags

| Flag | Default | Meaning |
|---|---|---|
| `--target` | `https://127.0.0.1:8443` (HTTP vectors), `127.0.0.1:8443` (`syn`), `127.0.0.1:5353` (`udp`) | URL for HTTP vectors, `host:port` for `syn`/`udp` |
| `--duration` | `10s` | Total run length; Ctrl-C ends early and still prints the report |
| `--timeout` | `5s` | Per-operation timeout |
| `--rate` | `0` (unlimited) | Global cap in units per second (requests, streams or packets) |
| `--workers` | `50` HTTP, `4` syn/udp | Concurrent workers / connections |
| `--authorized` | `false` | Required for any non-loopback target (see safety gate) |
| `--quiet` | `false` | Suppress the start banner and the once-per-second live status line |
| `--json` | `false` | Print the JSON report to stdout instead of the human table |
| `--json-out PATH` | — | Also write the JSON report to `PATH` |

### HTTP flags (`http1`, `http2`, `http3`, `mixed`)

| Flag | Default | Meaning |
|---|---|---|
| `--insecure` | `false` | Skip TLS certificate verification (lab / self-signed targets) |
| `--method` | `GET` | HTTP method |
| `--path` | `/` | Request path (may include a query string) |
| `--body-size` | `0` | Request body bytes for `POST`/`PUT`/`PATCH` (deterministic `abcdef…` pattern) |
| `--header "Name: Value"` | — | Extra request header; repeatable |
| `--cache-bust` | `false` | Append a fresh random `_sq=<token>` query parameter to every request |
| `--user-agent` | `squall/0.1.0` | `User-Agent` value |
| `--rapid-reset` | `false` | `http2` only: HEADERS then RST_STREAM (CVE-2023-44487) |
| `--zero-rtt` | `true` | `http3` only: use 0-RTT on resumed QUIC sessions (`--zero-rtt=false` to disable) |

### Packet flags

| Flag | Vector | Default | Meaning |
|---|---|---|---|
| `--spoof` | `syn` | `true` | Randomise the source IP of every SYN packet |
| `--source-ip` | `syn` | `""` (kernel choice) | Fixed source IP when `--spoof=false` |
| `--preset` | `udp` | `raw` | `raw`, `dns`, `ntp`, `memcached`, `cldap`, `ssdp` |
| `--payload-size` | `udp` | `512` | Payload bytes for the `raw` preset |

### Lab flags

`--http1-addr`, `--tls-addr`, `--udp-addr` (defaults `127.0.0.1:8080`, `127.0.0.1:8443`,
`127.0.0.1:5353`), `--cert-out PATH` (write the lab's self-signed certificate PEM), `--quiet`.

---

## Safety rails

- **Authorization gate.** A non-loopback target is refused unless `--authorized` is passed:

  ```console
  $ ./squall http3 --target https://example.com --duration 1s
  target example.com is not loopback; pass --authorized to confirm you own or are authorized to test it
  $ echo $?
  2
  ```

  Loopback means `localhost`, any `127.0.0.0/8` address or `::1`. Pass `--authorized` to confirm you
  own or are explicitly authorized to test the target.
- **Rate cap.** `--rate N` caps the whole run at `N` units/second across all workers (`mixed` splits
  the cap across its three sub-vectors).
- **Bounded duration.** Every run ends after `--duration` (default 10s) or on Ctrl-C, and always
  prints its report.
- **Loopback defaults.** Nothing in the tool points at a real third-party host.

---

## Reports

The human table is printed to stdout; the live status line and banner go to stderr (so
`--quiet --json` gives you clean machine-readable output).

```json
{
  "tool": "squall",
  "version": "0.1.0",
  "vector": "http3",
  "target": "https://127.0.0.1:18443",
  "started_at": "2026-12-23T15:44:18Z",
  "duration_seconds": 1.021968291,
  "sent": 46,
  "responses": 44,
  "errors": 0,
  "bytes_sent": 3312,
  "bytes_received": 132,
  "requests_per_second": 45.01118127157235,
  "send_mbps": 0.02592644041242567,
  "recv_mbps": 0.0010333001613647911,
  "success_rate": 0.9565217391304348,
  "latency_ms": { "p50": 10.59, "p90": 50.49, "p95": 50.49, "p99": 81.62, "max": 81.62 },
  "status_class": { "2xx": 44 }
}
```

*(real `squall http3 --json` output; latency values rounded for readability)*

- `requests_per_second = sent / elapsed`; `send_mbps` / `recv_mbps = bytes × 8 / elapsed / 10^6`.
- `success_rate = responses / sent` (0–1). For `syn` and `udp`, "responses" means replies received;
  for UDP that is the echo/responder reply count.
- `latency_ms` is measured for HTTP vectors that receive responses; percentiles come from a
  log-spaced histogram and are clamped to the observed maximum.
- `amplification = bytes_received / bytes_sent` appears **only for `udp`**.
- `syn_spoof` appears **only for `syn`**.
- `bytes_sent` for HTTP vectors is an estimate of the on-the-wire request size (exact for HTTP/1.1;
  an upper bound for HTTP/2 and HTTP/3, whose headers are compressed).
- **Rapid Reset:** each unit is a `HEADERS` + `RST_STREAM` pair. The stream is cancelled before the
  server answers, so a rapid-reset run normally reports `responses: 0`, `errors: 0` and
  `success_rate: 0` — look at `sent` (streams opened) and `errors` instead. `mixed` runs HTTP/2 in
  normal mode, not rapid reset.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Run finished (deadline, Ctrl-C, or clean completion); help/version/vectors |
| `1` | Fatal vector error (report still printed), unknown vector, `--json-out` write failure |
| `2` | Usage error: unknown command/flag, bad flag value, invalid target, missing `--authorized` |

---

## Architecture diagrams

Six diagrams showing how `squall` is put together — each one is 1600×1000, click an image to open it full size.

| | |
|---|---|
| [![Architecture](docs/diagrams/01-architecture.png)](docs/diagrams/01-architecture.png) **1 · Architecture** — CLI → engine → vectors → wire → target or built-in lab | [![Life of one run](docs/diagrams/02-run-lifecycle.png)](docs/diagrams/02-run-lifecycle.png) **2 · Life of one run** — parse → validate → authorize → arm → flood → report |
| [![Vector atlas](docs/diagrams/03-vector-atlas.png)](docs/diagrams/03-vector-atlas.png) **3 · Vector atlas** — what each vector opens, sends, counts and needs | [![Inside HTTP/2 Rapid Reset](docs/diagrams/04-rapid-reset.png)](docs/diagrams/04-rapid-reset.png) **4 · Inside HTTP/2 Rapid Reset** — the raw frame sequence behind `--rapid-reset` |
| [![Inside HTTP/3 with 0-RTT](docs/diagrams/05-http3-zerortt.png)](docs/diagrams/05-http3-zerortt.png) **5 · Inside HTTP/3 with 0-RTT** — cold start, session ticket, resumed first flight | [![squall lab](docs/diagrams/06-lab-target.png)](docs/diagrams/06-lab-target.png) **6 · squall lab** — listeners, counters and the loopback benchmark |

---

## How it works

- **HTTP/3 + 0-RTT** — `github.com/quic-go/quic-go/http3`. With `--zero-rtt` (default) the vector
  keeps a small pool of transports that share one TLS session cache: the first connection does a
  full handshake, later ones resume and send `GET`/`HEAD` requests in the 0-RTT flight (quic-go's
  `GET_0RTT`/`HEAD_0RTT` pseudo-methods). If the server rejects early data, quic-go retries after the
  handshake. Other methods always wait for the handshake.
- **HTTP/2 Rapid Reset** — raw frames via `golang.org/x/net/http2.Framer` + HPACK. Each worker holds
  its own TLS connection (ALPN `h2`): client preface, `SETTINGS` exchange, then on every unit a
  `HEADERS` frame (`END_HEADERS`, no `END_STREAM`) on the next odd stream ID immediately followed by
  `RST_STREAM(CANCEL)`. A reader goroutine drains server frames (acking `SETTINGS`/`PING`) and flags
  `GOAWAY`/EOF so the worker reconnects.
- **HTTP/1.1 & normal HTTP/2** — `net/http` with tuned transports (`http1` pins HTTP/1.1 via
  `TLSNextProto`; `http2` uses `ForceAttemptHTTP2`), keep-alive connection reuse, body drained to EOF
  so connections are reused.
- **SYN** — a 40-byte IPv4 + TCP SYN packet per unit on one `AF_INET/SOCK_RAW` socket with
  `IP_HDRINCL`: random source port, sequence number and IP ID, `DF` set, TTL 64, window 64240, both
  checksums computed (TCP includes the IPv4 pseudo-header). With `--spoof` each packet carries a
  fresh random public-looking source address (private, loopback, CGNAT, link-local, documentation,
  benchmark and multicast ranges excluded).
- **UDP** — each worker owns one unconnected UDP socket plus a reader goroutine. Presets build real
  protocol payloads: a recursive DNS `ANY` query for a random label under `example.com`, a 48-byte
  NTP mode-7 MONLIST request (`17 00 03 2a` …), memcached `stats\r\n`, a 28-byte BER CLDAP rootDSE
  SearchRequest, or an SSDP `M-SEARCH`. Replies are counted and measured, which is what feeds the
  amplification figure.
- **Accounting** — lock-free atomic counters and a 61-bucket log-spaced latency histogram
  (`internal/engine`); a token-bucket limiter (burst 1) paces units when `--rate` is set.

### Lab target

`squall lab` runs an in-process target for demos, tests and benchmarking:

| Listener | Protocol | Behaviour |
|---|---|---|
| `--http1-addr` | plaintext HTTP/1.1 | `200 ok` on every request |
| `--tls-addr` (TCP) | TLS with ALPN `h2` + `http/1.1` | `200 ok`; self-signed ECDSA P-256 certificate (`localhost`, `127.0.0.1`, `::1`, valid 24h) |
| `--tls-addr` (UDP) | HTTP/3 over QUIC | `200 ok`, 0-RTT enabled |
| `--udp-addr` | UDP echo | echoes each datagram back, so amplification reads ≈ 1.0× |

`GET /__lab/stats` on any of the three HTTP listeners returns JSON counters
(`http1`, `tls`, `http3`, `udp`) and is not itself counted. `tls` counts HTTP/2 and HTTP/1.1
requests that arrived over the TLS listener.

---

## Development

```bash
gofmt -l .              # must be empty
go vet ./...
go test ./... -count=1
go test -race ./... -count=1
```

Layout:

```
main.go                 entry point
internal/attack/        vectors (http1, http2 + rapid reset, http3, syn, udp, mixed) + registry
internal/engine/        Collector (counters + latency histogram) and Limiter
internal/cli/           flag parsing, safety gate, live status, human/JSON reports
internal/lab/           local HTTP/1.1 + HTTP/2 + HTTP/3 + UDP echo target
internal/version/       version string
```

---

## Brand & assets

`squall` wears the **giuskywalkerxyz** palette, type (JetBrains Mono + Inter) and `root@giuskywalker:~#`
prompt — and its own concept, **the gust**:
wind-blown green code, a giant wind-ribbon **S** cutting across the canvas, gust streaks in green,
teal and red, skewed motion type and one accent per vector chip (`http3` teal · `http2` red · `http1`
green · `mixed` magenta · `syn` orange · `udp` acid). The mark, lockups, README banner, social card,
brand sheet and usage notes live in [`docs/brand/`](docs/brand/README.md); start with the one-page
[brand sheet](docs/brand/squall-brand-sheet.png). Architecture diagrams are in
[`docs/diagrams/`](docs/diagrams/).

<img src="docs/brand/gust.svg" alt="" width="100%">

<p align="center">
  <a href="docs/brand/squall-brand-sheet.png"><img src="docs/brand/squall-brand-sheet.png" alt="squall brand sheet — mark, palette, typography and voice" width="100%"></a>
</p>

---

## Prior art & credits

Inspired by the classics — `h2load`, `wrk`, `hey`, `vegeta`, `slowloris`, `hping3`, `dnsperf` — and
by the public disclosure of HTTP/2 Rapid Reset (CVE-2023-44487). Built on
[quic-go](https://github.com/quic-go/quic-go), [golang.org/x/net](https://pkg.go.dev/golang.org/x/net)
and [golang.org/x/time](https://pkg.go.dev/golang.org/x/time). `squall` is original code, MIT
licensed.

## Authorized-use notice

`squall` generates real traffic that can degrade or knock a service offline. Use it only against
systems **you own or are explicitly authorized to test**, within the scope and rate limits of that
authorization. The default target is loopback and non-loopback targets require `--authorized`. You
are responsible for lawful use.

## License

[MIT](LICENSE) © 2026 giuskywalkerxyz
