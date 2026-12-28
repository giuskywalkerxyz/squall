<p align="center">
  <a href="https://github.com/giuskywalkerxyz/squall">
    <img src="assets/logo/squall.svg" alt="squall — multi-vector DoS stress tester" width="100%">
  </a>
</p>

<p align="center"><em>A modern, authorized-use multi-vector DoS stress tester in a single Go binary.</em></p>

`squall` (noun: a sudden, violent gust of wind) throws today's highest-impact denial-of-service
techniques at a target **you own or are authorized to test**, then reports exactly what happened:
throughput, latency percentiles, status classes, errors and — for UDP — amplification. It ships
with its own local **lab target**, so you can exercise every vector without touching a third party.

<p align="center">
  <img src="docs/demo/squall-demo.gif" alt="squall flooding its built-in lab target across HTTP/2 rapid-reset, HTTP/3, mixed and UDP vectors" width="100%">
</p>

## Vectors

| Vector | What it does |
|---|---|
| `http3` | HTTP/3 over QUIC, with 0-RTT on resumed sessions |
| `http2 --rapid-reset` | HTTP/2 Rapid Reset (CVE-2023-44487): `HEADERS` then an immediate `RST_STREAM` |
| `http2` | HTTP/2 request flood over TLS (ALPN `h2`) |
| `http1` | HTTP/1.1 keep-alive flood, plaintext or TLS |
| `mixed` | HTTP/1.1 + HTTP/2 + HTTP/3 against one HTTPS endpoint at once |
| `syn` | Raw IPv4 TCP SYN flood with optional source-IP spoofing (needs root / `CAP_NET_RAW`) |
| `udp` | UDP flood with reflection presets (`dns`, `ntp`, `memcached`, `cldap`, `ssdp`); measures amplification |

## Install

Requires **Go 1.27+** (no cgo, no runtime dependencies).

```bash
go install github.com/giuskywalkerxyz/squall@latest
# or from source
git clone https://github.com/giuskywalkerxyz/squall.git && cd squall && go build -o squall .
```

Prebuilt binaries are on the [Releases](https://github.com/giuskywalkerxyz/squall/releases) page.

## Usage

Start the built-in lab in one terminal:

```console
root@giuskywalker:~# squall lab
squall lab listening:
  http/1.1  http://127.0.0.1:8080
  tls       https://127.0.0.1:8443  (HTTP/2 + HTTP/1.1)
  http/3    https://127.0.0.1:8443  (QUIC over UDP)
  udp echo  udp://127.0.0.1:5353
press Ctrl-C to stop
```

Point vectors at it from another:

```console
root@giuskywalker:~# squall http3 --target https://127.0.0.1:8443 --insecure --duration 2s
squall 0.1.0 — http3 → https://127.0.0.1:8443

  duration        2.00s
  sent            48289 requests (24135.6 req/s)
  responses       48244
  errors          0
  success rate    99.91%
  bytes sent      3.48 MB (13.90 Mbps)
  bytes received  144.7 KB (0.58 Mbps)
  latency (ms)    p50=1.42  p90=4.34  p95=6.78  p99=13.23  max=24.41
  status classes  2xx=48244
```

The other vectors follow the same shape:

```bash
squall http1  --target http://127.0.0.1:8080  --duration 3s --cache-bust
squall http2  --target https://127.0.0.1:8443 --insecure --rapid-reset --duration 3s
squall mixed  --target https://127.0.0.1:8443 --insecure --duration 3s
squall udp    --target 127.0.0.1:5353 --preset dns --rate 100 --duration 3s
sudo squall syn --target 127.0.0.1:8443 --duration 5s            # raw sockets need root
```

Add `--json` for a machine-readable report and `--quiet` (`-q`) to silence the banner and the live
status line. If `8080`/`8443`/`5353` are busy, pass `--http1-addr` / `--tls-addr` / `--udp-addr` (or `:0`
for an ephemeral port). Run `squall help` for the full flag reference and `squall vectors` to list
the vectors.

## Authorized use

`squall` generates real traffic that can degrade or take a service offline. Use it **only** against
systems you own or are explicitly authorized to test, within the scope and rate limits of that
authorization.

- Non-loopback targets are refused unless you pass `--authorized`.
- `--rate` caps the whole run, `--duration` bounds it, and Ctrl-C ends it early — each still prints
  the report.
- Defaults point at loopback: nothing targets a third party out of the box.

You are responsible for lawful use.

## License

[MIT](LICENSE) © 2026 giuskywalkerxyz
