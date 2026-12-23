// Package lab implements squall's built-in local lab target. A single
// Server serves plaintext HTTP/1.1, TLS (HTTP/2 and HTTP/1.1 on one TCP
// port), HTTP/3 over QUIC on the same port as TLS (UDP) and a UDP echo
// responder, so squall and its tests never need a third-party target.
package lab

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const (
	// DefaultHTTP1Addr is the default listen address of the plaintext HTTP/1.1 server.
	DefaultHTTP1Addr = "127.0.0.1:8080"
	// DefaultTLSAddr is the default listen address of the TLS server. The
	// same port carries HTTP/2 and HTTP/1.1 over TCP and HTTP/3 over UDP.
	DefaultTLSAddr = "127.0.0.1:8443"
	// DefaultUDPAddr is the default listen address of the UDP echo responder.
	DefaultUDPAddr = "127.0.0.1:5353"

	// StatsPath is the request path that returns the lab's counters as JSON.
	// Requests to it are not counted.
	StatsPath = "/__lab/stats"

	okBody = "ok\n"

	// shutdownTimeout bounds how long Close waits for in-flight requests
	// before connections are aborted.
	shutdownTimeout = time.Second
	// bindAttempts is how many ephemeral TCP ports are tried when a TLS
	// address with port 0 must find a port that is free on both TCP and UDP.
	bindAttempts = 64
)

// Config configures a lab Server. Zero-valued address fields fall back to
// the package defaults (DefaultHTTP1Addr, DefaultTLSAddr, DefaultUDPAddr).
type Config struct {
	// HTTP1Addr is the plaintext HTTP/1.1 listen address (default 127.0.0.1:8080).
	HTTP1Addr string
	// TLSAddr is the TLS listen address for HTTP/2 + HTTP/1.1 (TCP) and
	// HTTP/3 (UDP on the same port) (default 127.0.0.1:8443).
	TLSAddr string
	// UDPAddr is the UDP echo responder listen address (default 127.0.0.1:5353).
	UDPAddr string
	// CertOut, when non-empty, is a path the self-signed certificate PEM is
	// written to (mode 0644) before Start returns.
	CertOut string
	// Quiet suppresses the listening summary printed to Out.
	Quiet bool
	// Out receives the listening summary when Quiet is false. Nil discards it.
	Out io.Writer
}

// RequestStats counts HTTP transactions handled by one HTTP listener.
// Bytes is the number of response body bytes written ("ok\n" is 3 bytes per
// response); protocol framing is not included.
type RequestStats struct {
	Requests int64 `json:"requests"`
	Bytes    int64 `json:"bytes"`
}

// PacketStats counts datagrams handled by the UDP echo responder.
type PacketStats struct {
	Packets int64 `json:"packets"`
	Bytes   int64 `json:"bytes"`
}

// Stats is a point-in-time view of everything the lab has served.
type Stats struct {
	HTTP1 RequestStats `json:"http1"`
	TLS   RequestStats `json:"tls"`
	HTTP3 RequestStats `json:"http3"`
	UDP   PacketStats  `json:"udp"`
}

// Addrs holds the resolved host:port addresses the lab is actually bound
// to. TLS is shared by the HTTP/2, HTTP/1.1-over-TLS and HTTP/3 servers.
type Addrs struct {
	HTTP1 string
	TLS   string
	UDP   string
}

// atomicCounter backs one RequestStats or PacketStats entry.
type atomicCounter struct {
	units atomic.Int64
	bytes atomic.Int64
}

// Server is a running lab target. All methods are safe for concurrent use.
type Server struct {
	addrs Addrs

	http1Srv *http.Server
	tlsSrv   *http.Server
	h3Srv    *http3.Server

	h3Conn  net.PacketConn // UDP socket shared with the HTTP/3 server
	udpConn net.PacketConn // UDP echo responder socket

	http1Count atomicCounter
	tlsCount   atomicCounter
	http3Count atomicCounter
	udpCount   atomicCounter

	closing atomic.Bool
	closed  chan struct{}

	closeOnce sync.Once
	closeErr  error
	wg        sync.WaitGroup
}

// Start binds every lab listener, begins serving and returns once they are
// up. The server shuts down when ctx is done; Close may also be called
// directly. Start returns an error (without leaking ports) if any listener
// cannot be bound.
func Start(ctx context.Context, cfg Config) (*Server, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	cfg = withDefaults(cfg)
	http1Addr, tlsAddr, udpAddr := cfg.HTTP1Addr, cfg.TLSAddr, cfg.UDPAddr

	cert, certPEM, err := selfSignedCert(time.Now())
	if err != nil {
		return nil, fmt.Errorf("lab: generate certificate: %w", err)
	}
	if cfg.CertOut != "" {
		if err := os.WriteFile(cfg.CertOut, certPEM, 0o644); err != nil {
			return nil, fmt.Errorf("lab: write certificate: %w", err)
		}
	}

	// quic-go warns once, through the standard log package, when the OS
	// refuses to grow the UDP socket buffers. The lab echoes small datagrams
	// and does not need large buffers, so silence that warning unless the
	// caller set the variable explicitly.
	if _, ok := os.LookupEnv("QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING"); !ok {
		_ = os.Setenv("QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING", "true")
	}

	h1Ln, err := net.Listen("tcp", http1Addr)
	if err != nil {
		return nil, fmt.Errorf("lab: listen http1 %s: %w", http1Addr, err)
	}
	tlsLn, h3Conn, err := listenTCPAndUDP(tlsAddr)
	if err != nil {
		_ = h1Ln.Close()
		return nil, fmt.Errorf("lab: listen tls/http3 %s: %w", tlsAddr, err)
	}
	udpConn, err := net.ListenPacket("udp", udpAddr)
	if err != nil {
		_ = h1Ln.Close()
		_ = tlsLn.Close()
		_ = h3Conn.Close()
		return nil, fmt.Errorf("lab: listen udp %s: %w", udpAddr, err)
	}

	s := &Server{
		addrs: Addrs{
			HTTP1: h1Ln.Addr().String(),
			TLS:   tlsLn.Addr().String(),
			UDP:   udpConn.LocalAddr().String(),
		},
		h3Conn:  h3Conn,
		udpConn: udpConn,
		closed:  make(chan struct{}),
	}

	// A discard logger keeps net/http from writing TLS handshake noise to
	// the process stderr while a stress test is hammering the listener.
	quietLog := log.New(io.Discard, "", 0)
	newTLS := func() *tls.Config {
		return &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"h2", "http/1.1"},
		}
	}

	s.http1Srv = &http.Server{
		Handler:           s.handler(&s.http1Count),
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          quietLog,
	}
	s.tlsSrv = &http.Server{
		Handler:           s.handler(&s.tlsCount),
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          quietLog,
		TLSConfig:         newTLS(),
	}
	s.h3Srv = &http3.Server{
		Handler:    s.handler(&s.http3Count),
		TLSConfig:  newTLS(),
		QUICConfig: &quic.Config{Allow0RTT: true},
	}

	s.wg.Add(4)
	go func() {
		defer s.wg.Done()
		// Serve and ServeTLS return http.ErrServerClosed after shutdown.
		_ = s.http1Srv.Serve(h1Ln)
	}()
	go func() {
		defer s.wg.Done()
		// ServeTLS with empty file names uses TLSConfig.Certificates and
		// wires up HTTP/2 for the "h2" ALPN protocol.
		_ = s.tlsSrv.ServeTLS(tlsLn, "", "")
	}()
	go func() {
		defer s.wg.Done()
		_ = s.h3Srv.Serve(h3Conn)
	}()
	go func() {
		defer s.wg.Done()
		s.serveUDP(udpConn)
	}()
	go func() {
		select {
		case <-ctx.Done():
			_ = s.Close()
		case <-s.closed:
		}
	}()

	if !cfg.Quiet && cfg.Out != nil {
		fmt.Fprint(cfg.Out, FormatSummary(s.addrs))
	}
	return s, nil
}

// withDefaults fills empty listen addresses with the package defaults.
func withDefaults(cfg Config) Config {
	if cfg.HTTP1Addr == "" {
		cfg.HTTP1Addr = DefaultHTTP1Addr
	}
	if cfg.TLSAddr == "" {
		cfg.TLSAddr = DefaultTLSAddr
	}
	if cfg.UDPAddr == "" {
		cfg.UDPAddr = DefaultUDPAddr
	}
	return cfg
}

// Addrs returns the resolved addresses the lab is bound to.
func (s *Server) Addrs() Addrs { return s.addrs }

// Stats returns the current request and packet counters.
func (s *Server) Stats() Stats {
	return Stats{
		HTTP1: RequestStats{
			Requests: s.http1Count.units.Load(),
			Bytes:    s.http1Count.bytes.Load(),
		},
		TLS: RequestStats{
			Requests: s.tlsCount.units.Load(),
			Bytes:    s.tlsCount.bytes.Load(),
		},
		HTTP3: RequestStats{
			Requests: s.http3Count.units.Load(),
			Bytes:    s.http3Count.bytes.Load(),
		},
		UDP: PacketStats{
			Packets: s.udpCount.units.Load(),
			Bytes:   s.udpCount.bytes.Load(),
		},
	}
}

// Close gracefully shuts the lab down and releases every port. In-flight
// requests get a short grace period before connections are aborted. Close
// is idempotent and safe to call concurrently with the context watcher
// started by Start; every call returns the result of the first shutdown.
func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		s.closeErr = s.shutdown()
		close(s.closed)
	})
	return s.closeErr
}

func (s *Server) shutdown() error {
	s.closing.Store(true)

	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()

	var errs []error

	// HTTP/1.1 and TLS: Shutdown closes the listener immediately and waits
	// for active requests. If the grace period expires, force the close.
	if s.http1Srv != nil {
		if err := s.http1Srv.Shutdown(ctx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
			errs = append(errs, err)
		}
		if err := s.http1Srv.Close(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errs = append(errs, err)
		}
	}
	if s.tlsSrv != nil {
		if err := s.tlsSrv.Shutdown(ctx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
			errs = append(errs, err)
		}
		if err := s.tlsSrv.Close(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errs = append(errs, err)
		}
	}

	// HTTP/3: Shutdown sends GOAWAY and waits for peers to disconnect;
	// on timeout it force-closes the QUIC listener itself. The UDP socket
	// was supplied by us, so http3.Server never closes it.
	if s.h3Srv != nil {
		if err := s.h3Srv.Shutdown(ctx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
			errs = append(errs, err)
		}
	}
	if s.h3Conn != nil {
		if err := s.h3Conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}

	// UDP echo responder: closing the socket unblocks ReadFrom.
	if s.udpConn != nil {
		if err := s.udpConn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}

	s.wg.Wait()
	return errors.Join(errs...)
}

// handler returns the HTTP handler for one counter set. Every request
// except StatsPath is answered with 200 "ok\n" and counted; StatsPath
// returns the JSON Stats snapshot without being counted.
func (s *Server) handler(c *atomicCounter) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == StatsPath {
			body, err := json.Marshal(s.Stats())
			if err != nil {
				http.Error(w, "stats encode error", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			_, _ = w.Write(body)
			return
		}
		c.units.Add(1)
		h := w.Header()
		h.Set("Content-Type", "text/plain; charset=utf-8")
		h.Set("Content-Length", strconv.Itoa(len(okBody)))
		w.WriteHeader(http.StatusOK)
		n, _ := io.WriteString(w, okBody)
		if r.Method != http.MethodHead && n > 0 {
			c.bytes.Add(int64(n))
		}
	})
}

// serveUDP echoes every datagram back to its sender, counting packets and
// payload bytes. It returns when the socket is closed.
func (s *Server) serveUDP(pc net.PacketConn) {
	buf := make([]byte, 65535)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || s.closing.Load() {
				return
			}
			continue
		}
		if n <= 0 {
			continue
		}
		s.udpCount.units.Add(1)
		s.udpCount.bytes.Add(int64(n))
		_, _ = pc.WriteTo(buf[:n], addr)
	}
}

// FormatSummary renders the human-readable listening summary for addrs.
func FormatSummary(a Addrs) string {
	return fmt.Sprintf("squall lab listening:\n"+
		"  http/1.1  http://%s\n"+
		"  tls       https://%s  (HTTP/2 + HTTP/1.1)\n"+
		"  http/3    https://%s  (QUIC over UDP)\n"+
		"  udp echo  udp://%s\n",
		a.HTTP1, a.TLS, a.TLS, a.UDP)
}

// listenTCPAndUDP binds TCP and UDP on the same host:port. With port 0 the
// kernel picks a TCP port first and the matching UDP port is bound; if that
// UDP port is taken another TCP port is tried.
func listenTCPAndUDP(addr string) (net.Listener, net.PacketConn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, nil, err
	}
	p, err := strconv.Atoi(port)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid port %q: %w", port, err)
	}
	if p != 0 {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return nil, nil, err
		}
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			_ = ln.Close()
			return nil, nil, err
		}
		return ln, pc, nil
	}

	var lastErr error
	for i := 0; i < bindAttempts; i++ {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return nil, nil, err
		}
		tcpAddr, ok := ln.Addr().(*net.TCPAddr)
		if !ok {
			_ = ln.Close()
			return nil, nil, fmt.Errorf("unexpected tcp listener address %s", ln.Addr())
		}
		pc, err := net.ListenPacket("udp", net.JoinHostPort(host, strconv.Itoa(tcpAddr.Port)))
		if err == nil {
			return ln, pc, nil
		}
		lastErr = err
		_ = ln.Close()
	}
	return nil, nil, fmt.Errorf("no port free on both tcp and udp after %d attempts: %w", bindAttempts, lastErr)
}
