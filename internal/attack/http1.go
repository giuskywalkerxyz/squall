package attack

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"time"

	"github.com/giuskywalkerxyz/squall/internal/engine"
)

// http1Attacker is the "http1" vector: a keep-alive HTTP/1.1 request flood
// over plaintext or TLS 1.3. Each of cfg.Workers goroutines owns one
// persistent connection and pipelines one request at a time on it, so the
// connection count stays at cfg.Workers while the limiter caps the request
// rate. HTTP/2 is switched off explicitly (TLSNextProto empty map,
// ForceAttemptHTTP2 false, ALPN "http/1.1" only) so an h2-capable server
// still answers over HTTP/1.1.
type http1Attacker struct{}

func init() { Register("http1", func() Attacker { return http1Attacker{} }) }

// Run implements Attacker.
func (http1Attacker) Run(ctx context.Context, cfg Config, col *engine.Collector, lim *engine.Limiter) error {
	return runHTTP1(ctx, cfg, col, lim)
}

// runHTTP1 is shared by the http1 vector and the mixed vector.
func runHTTP1(ctx context.Context, cfg Config, col *engine.Collector, lim *engine.Limiter) error {
	u, err := validateTarget(cfg.Target)
	if err != nil {
		return err
	}
	rb, err := newRequestBuilder(cfg, u)
	if err != nil {
		return err
	}
	workers := effectiveWorkers(cfg)
	timeout := effectiveTimeout(cfg)

	tr := &http.Transport{
		// No proxy: floods should go straight to the configured target.
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   timeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSClientConfig:     tlsConfigFor(u, cfg, []string{"http/1.1"}, tls.VersionTLS12),
		TLSHandshakeTimeout: timeout,
		// Skip gzip negotiation/decoding: we want raw response bytes.
		DisableCompression: true,
		// One idle keep-alive connection per worker, plus slack for races
		// while a connection is being re-established.
		MaxIdleConns:        workers * 2,
		MaxIdleConnsPerHost: workers,
		MaxConnsPerHost:     workers,
		IdleConnTimeout:     90 * time.Second,
		// Disable HTTP/2: an empty TLSNextProto map makes net/http ignore the
		// h2 ALPN offer entirely.
		ForceAttemptHTTP2: false,
		TLSNextProto:      map[string]func(string, *tls.Conn) http.RoundTripper{},
	}
	defer tr.CloseIdleConnections()

	return floodHTTP(ctx, cfg, rb, col, lim, func(_ int, req *http.Request) (*http.Response, error) {
		return tr.RoundTrip(req)
	})
}
