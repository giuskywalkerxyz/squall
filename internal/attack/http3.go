package attack

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/giuskywalkerxyz/squall/internal/engine"
)

// http3MaxTransports caps the number of QUIC transports (one UDP socket and
// connection each) the 0-RTT pool opens. A handful of resumed connections is
// enough to exercise 0-RTT without turning the vector into a handshake storm.
const http3MaxTransports = 8

// http3Attacker is the "http3" vector: an HTTP/3 request flood over QUIC
// (ALPN h3) using quic-go's http3.Transport. Requests and responses flow over
// QUIC streams, so one transport multiplexes all of its workers; headers are
// compressed with QPACK by the transport.
//
// 0-RTT (Config.ZeroRTT, on by default from the CLI): quic-go v0.67 selects
// client-side 0-RTT by request method, so GET and HEAD are sent as the
// transport's GET_0RTT / HEAD_0RTT pseudo-methods. The transport converts
// them back to GET/HEAD on the wire and transmits the request in the 0-RTT
// flight whenever the connection is a resumed session. Resumption needs a
// cached TLS session ticket, so in this mode the vector keeps a small pool of
// transports that share one tls.ClientSessionCache: the first connection
// does a full handshake, later ones resume with 0-RTT. Other methods always
// wait for the handshake to complete. If the server rejects 0-RTT, quic-go
// retries the request after the handshake transparently.
type http3Attacker struct{}

func init() { Register("http3", func() Attacker { return http3Attacker{} }) }

// Run implements Attacker.
func (http3Attacker) Run(ctx context.Context, cfg Config, col *engine.Collector, lim *engine.Limiter) error {
	return runHTTP3(ctx, cfg, col, lim)
}

// runHTTP3 is shared by the http3 vector and the mixed vector.
func runHTTP3(ctx context.Context, cfg Config, col *engine.Collector, lim *engine.Limiter) error {
	u, err := validateTarget(cfg.Target)
	if err != nil {
		return err
	}
	if u.Scheme != "https" {
		return fmt.Errorf("target must be an https URL (got %q)", cfg.Target)
	}
	rb, err := newRequestBuilder(cfg, u)
	if err != nil {
		return err
	}
	workers := effectiveWorkers(cfg)
	timeout := effectiveTimeout(cfg)

	if cfg.ZeroRTT {
		switch rb.method {
		case http.MethodGet:
			rb.method = http3.MethodGet0RTT
		case http.MethodHead:
			rb.method = http3.MethodHead0RTT
		}
	}

	nTransports := 1
	if cfg.ZeroRTT && workers > 1 {
		nTransports = min(workers, http3MaxTransports)
	}
	var sessionCache tls.ClientSessionCache
	if cfg.ZeroRTT {
		sessionCache = tls.NewLRUClientSessionCache(64)
	}

	transports := make([]*http3.Transport, nTransports)
	for i := range transports {
		tlsConf := tlsConfigFor(u, cfg, []string{http3.NextProtoH3}, tls.VersionTLS13)
		tlsConf.ClientSessionCache = sessionCache
		transports[i] = &http3.Transport{
			TLSClientConfig: tlsConf,
			QUICConfig: &quic.Config{
				// Allow0RTT is consulted by the server side of a QUIC
				// stack; it is set here to mirror cfg.ZeroRTT and is
				// harmless on the client. The client-side switch that
				// actually matters is the GET_0RTT/HEAD_0RTT method above.
				Allow0RTT:            cfg.ZeroRTT,
				HandshakeIdleTimeout: timeout,
			},
			DisableCompression: true,
		}
	}
	defer func() {
		for _, tr := range transports {
			tr.CloseIdleConnections()
			_ = tr.Close()
		}
	}()

	return floodHTTP(ctx, cfg, rb, col, lim, func(worker int, req *http.Request) (*http.Response, error) {
		return transports[worker%len(transports)].RoundTrip(req)
	})
}
