package lab

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// startTestLab starts a lab on ephemeral loopback ports and registers its
// shutdown with the test.
func startTestLab(t *testing.T, mutate func(*Config)) *Server {
	t.Helper()
	cfg := Config{
		HTTP1Addr: "127.0.0.1:0",
		TLSAddr:   "127.0.0.1:0",
		UDPAddr:   "127.0.0.1:0",
		Quiet:     true,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv, err := Start(ctx, cfg)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		if err := srv.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return srv
}

// rootPool returns a cert pool trusting the certificate the lab presents.
func rootPool(t *testing.T, srv *Server) *x509.CertPool {
	t.Helper()
	conn, err := tls.Dial("tcp", srv.Addrs().TLS, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test-only probe
	if err != nil {
		t.Fatalf("tls dial: %v", err)
	}
	defer conn.Close()
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		t.Fatal("server presented no certificate")
	}
	pool := x509.NewCertPool()
	pool.AddCert(certs[0])
	return pool
}

// newH1Client returns a client that speaks HTTP/1.1 (also over TLS).
func newH1Client(pool *x509.CertPool) *http.Client {
	return &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    pool,
				NextProtos: []string{"http/1.1"},
			},
			// A non-nil TLSNextProto map disables net/http's automatic HTTP/2.
			TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{},
		},
	}
}

// newH2Client returns a client that negotiates HTTP/2 over TLS.
func newH2Client(pool *x509.CertPool) *http.Client {
	return &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    pool,
				NextProtos: []string{"h2", "http/1.1"},
			},
			ForceAttemptHTTP2: true,
		},
	}
}

// newH3Client returns an HTTP/3 client and its cleanup function.
func newH3Client(t *testing.T, pool *x509.CertPool) *http.Client {
	t.Helper()
	tr := &http3.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool},
		QUICConfig:      &quic.Config{},
	}
	t.Cleanup(func() { _ = tr.Close() })
	return &http.Client{Transport: tr, Timeout: 5 * time.Second}
}

// get performs a GET request and returns the response with its body read.
func get(t *testing.T, c *http.Client, url string) (*http.Response, string) {
	t.Helper()
	resp, err := c.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body of %s: %v", url, err)
	}
	return resp, string(body)
}

func TestWithDefaults(t *testing.T) {
	got := withDefaults(Config{})
	if got.HTTP1Addr != DefaultHTTP1Addr || got.TLSAddr != DefaultTLSAddr || got.UDPAddr != DefaultUDPAddr {
		t.Fatalf("withDefaults(Config{}) = %+v, want the package defaults", got)
	}
	custom := Config{HTTP1Addr: "127.0.0.1:1", TLSAddr: "127.0.0.1:2", UDPAddr: "127.0.0.1:3"}
	if got := withDefaults(custom); got != custom {
		t.Fatalf("withDefaults(custom) = %+v, want %+v", got, custom)
	}
}

func TestStartEphemeralPortsAndClose(t *testing.T) {
	srv := startTestLab(t, nil)
	addrs := srv.Addrs()

	http1Host, http1Port, err := net.SplitHostPort(addrs.HTTP1)
	if err != nil {
		t.Fatalf("HTTP1 addr %q: %v", addrs.HTTP1, err)
	}
	tlsHost, tlsPort, err := net.SplitHostPort(addrs.TLS)
	if err != nil {
		t.Fatalf("TLS addr %q: %v", addrs.TLS, err)
	}
	udpHost, udpPort, err := net.SplitHostPort(addrs.UDP)
	if err != nil {
		t.Fatalf("UDP addr %q: %v", addrs.UDP, err)
	}
	if http1Host != "127.0.0.1" || tlsHost != "127.0.0.1" || udpHost != "127.0.0.1" {
		t.Fatalf("unexpected hosts in addrs %+v", addrs)
	}
	for name, port := range map[string]string{"http1": http1Port, "tls": tlsPort, "udp": udpPort} {
		if port == "" || port == "0" {
			t.Errorf("%s port = %q, want a resolved ephemeral port", name, port)
		}
	}

	// The HTTP/3 socket must occupy the TLS port on UDP while the lab runs.
	if pc, err := net.ListenPacket("udp", net.JoinHostPort(tlsHost, tlsPort)); err == nil {
		_ = pc.Close()
		t.Errorf("udp %s was free while the lab was running; HTTP/3 is not bound on the TLS port", addrs.TLS)
	}

	if err := srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	// Every port must be free again: TCP for HTTP/1.1 and TLS, UDP for
	// HTTP/3 and the echo responder.
	for name, addr := range map[string]string{"http1": addrs.HTTP1, "tls": addrs.TLS} {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			t.Errorf("tcp %s (%s) still bound after Close: %v", name, addr, err)
			continue
		}
		_ = ln.Close()
	}
	for name, addr := range map[string]string{"http3": addrs.TLS, "udp": addrs.UDP} {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			t.Errorf("udp %s (%s) still bound after Close: %v", name, addr, err)
			continue
		}
		_ = pc.Close()
	}

	// Stats stays readable after shutdown.
	if got := srv.Stats(); got != (Stats{}) {
		t.Errorf("Stats after Close = %+v, want zero", got)
	}
}

func TestHTTP1SemanticsAndStats(t *testing.T) {
	srv := startTestLab(t, nil)
	base := "http://" + srv.Addrs().HTTP1
	c := newH1Client(nil)

	resp, body := get(t, c, base+"/hello/world?x=1")
	if resp.StatusCode != http.StatusOK || body != okBody {
		t.Fatalf("GET /hello/world = %d %q, want 200 %q", resp.StatusCode, body, okBody)
	}
	if got := resp.Header.Get("Content-Length"); got != "3" {
		t.Errorf("Content-Length = %q, want 3", got)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("Content-Type = %q, want text/plain", ct)
	}

	// Any method and path is answered the same way.
	req, err := http.NewRequest(http.MethodPost, base+"/submit", strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	postResp, err := c.Do(req)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	postBody, _ := io.ReadAll(postResp.Body)
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusOK || string(postBody) != okBody {
		t.Fatalf("POST /submit = %d %q, want 200 %q", postResp.StatusCode, postBody, okBody)
	}

	headResp, err := c.Head(base + "/head")
	if err != nil {
		t.Fatalf("HEAD: %v", err)
	}
	headBody, _ := io.ReadAll(headResp.Body)
	headResp.Body.Close()
	if headResp.StatusCode != http.StatusOK || len(headBody) != 0 {
		t.Fatalf("HEAD /head = %d body %q, want 200 with empty body", headResp.StatusCode, headBody)
	}

	want := Stats{HTTP1: RequestStats{Requests: 3, Bytes: 6}}
	if got := srv.Stats(); got != want {
		t.Fatalf("Stats = %+v, want %+v", got, want)
	}

	// The stats endpoint returns the same JSON without being counted.
	resp, body = get(t, c, base+StatsPath)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s = %d", StatsPath, resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("stats Content-Type = %q, want application/json", ct)
	}
	var fromHTTP Stats
	if err := json.Unmarshal([]byte(body), &fromHTTP); err != nil {
		t.Fatalf("stats JSON: %v (body %q)", err, body)
	}
	if fromHTTP != want {
		t.Errorf("stats endpoint = %+v, want %+v", fromHTTP, want)
	}
	if got := srv.Stats(); got != want {
		t.Errorf("Stats after %s = %+v, want unchanged %+v", StatsPath, got, want)
	}
}

func TestTLSServesHTTP2AndHTTP11(t *testing.T) {
	srv := startTestLab(t, nil)
	pool := rootPool(t, srv)
	base := "https://" + srv.Addrs().TLS

	// HTTP/1.1 over TLS.
	h1 := newH1Client(pool)
	resp, body := get(t, h1, base+"/one")
	if resp.StatusCode != http.StatusOK || body != okBody {
		t.Fatalf("HTTP/1.1 over TLS = %d %q, want 200 %q", resp.StatusCode, body, okBody)
	}
	if resp.ProtoMajor != 1 {
		t.Errorf("HTTP/1.1 client got proto %s, want HTTP/1.1", resp.Proto)
	}
	if resp.TLS == nil || resp.TLS.NegotiatedProtocol != "http/1.1" {
		t.Errorf("negotiated protocol = %+v, want http/1.1", resp.TLS)
	}

	// HTTP/2 over TLS.
	h2 := newH2Client(pool)
	resp, body = get(t, h2, base+"/two")
	if resp.StatusCode != http.StatusOK || body != okBody {
		t.Fatalf("HTTP/2 over TLS = %d %q, want 200 %q", resp.StatusCode, body, okBody)
	}
	if resp.ProtoMajor != 2 {
		t.Errorf("HTTP/2 client got proto %s, want HTTP/2.0", resp.Proto)
	}
	if resp.TLS == nil || resp.TLS.NegotiatedProtocol != "h2" {
		t.Errorf("negotiated protocol = %+v, want h2", resp.TLS)
	}

	want := Stats{TLS: RequestStats{Requests: 2, Bytes: 6}}
	if got := srv.Stats(); got != want {
		t.Fatalf("Stats = %+v, want %+v", got, want)
	}

	// Stats over HTTP/2 are returned and not counted.
	resp, body = get(t, h2, base+StatsPath)
	if resp.ProtoMajor != 2 {
		t.Errorf("stats request used %s, want HTTP/2.0", resp.Proto)
	}
	var fromStats Stats
	if err := json.Unmarshal([]byte(body), &fromStats); err != nil {
		t.Fatalf("stats JSON over h2: %v", err)
	}
	if fromStats != want {
		t.Errorf("stats over h2 = %+v, want %+v", fromStats, want)
	}
	if got := srv.Stats(); got != want {
		t.Errorf("Stats after stats request = %+v, want unchanged %+v", got, want)
	}
}

func TestHTTP3SemanticsAndStats(t *testing.T) {
	srv := startTestLab(t, nil)
	pool := rootPool(t, srv)
	base := "https://" + srv.Addrs().TLS
	c := newH3Client(t, pool)

	resp, body := get(t, c, base+"/h3")
	if resp.StatusCode != http.StatusOK || body != okBody {
		t.Fatalf("HTTP/3 GET = %d %q, want 200 %q", resp.StatusCode, body, okBody)
	}
	if resp.ProtoMajor != 3 {
		t.Fatalf("HTTP/3 client got proto %s, want HTTP/3.0", resp.Proto)
	}
	if got := resp.Header.Get("Content-Length"); got != "3" {
		t.Errorf("Content-Length = %q, want 3", got)
	}

	want := Stats{HTTP3: RequestStats{Requests: 1, Bytes: 3}}
	if got := srv.Stats(); got != want {
		t.Fatalf("Stats = %+v, want %+v", got, want)
	}

	resp, body = get(t, c, base+StatsPath)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("HTTP/3 stats = %d (%s)", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	var fromStats Stats
	if err := json.Unmarshal([]byte(body), &fromStats); err != nil {
		t.Fatalf("stats JSON over h3: %v", err)
	}
	if fromStats != want {
		t.Errorf("stats over h3 = %+v, want %+v", fromStats, want)
	}
	if got := srv.Stats(); got != want {
		t.Errorf("Stats after stats request = %+v, want unchanged %+v", got, want)
	}
}

func TestUDPEcho(t *testing.T) {
	srv := startTestLab(t, nil)
	conn, err := net.Dial("udp", srv.Addrs().UDP)
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer conn.Close()

	payloads := [][]byte{
		[]byte("hello squall"),
		bytes.Repeat([]byte("A"), 512),
		[]byte{0x00, 0xff, 0x10, 0x20},
	}
	total := 0
	buf := make([]byte, 2048)
	for i, p := range payloads {
		if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write(p); err != nil {
			t.Fatalf("write datagram %d: %v", i, err)
		}
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("read echo %d: %v", i, err)
		}
		if !bytes.Equal(buf[:n], p) {
			t.Fatalf("echo %d = %q, want %q", i, buf[:n], p)
		}
		total += len(p)
	}

	want := Stats{UDP: PacketStats{Packets: int64(len(payloads)), Bytes: int64(total)}}
	if got := srv.Stats(); got != want {
		t.Fatalf("Stats = %+v, want %+v", got, want)
	}
}

func TestCertOutAndValidity(t *testing.T) {
	certPath := filepath.Join(t.TempDir(), "lab-cert.pem")
	before := time.Now()
	srv := startTestLab(t, func(cfg *Config) { cfg.CertOut = certPath })
	after := time.Now()

	info, err := os.Stat(certPath)
	if err != nil {
		t.Fatalf("stat cert: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o644 {
		t.Errorf("cert file mode = %o, want 644", perm)
	}
	pemBytes, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read cert: %v", err)
	}
	block, rest := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatalf("cert file is not a CERTIFICATE PEM block: %q", pemBytes)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		t.Errorf("cert file has trailing data after the PEM block: %q", rest)
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}

	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("public key type = %T, want *ecdsa.PublicKey", leaf.PublicKey)
	}
	if pub.Curve != elliptic.P256() {
		t.Errorf("curve = %v, want P-256", pub.Curve.Params().Name)
	}
	if leaf.SerialNumber == nil || leaf.SerialNumber.Sign() <= 0 {
		t.Errorf("serial = %v, want a positive random serial", leaf.SerialNumber)
	}
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "localhost" {
		t.Errorf("DNSNames = %v, want [localhost]", leaf.DNSNames)
	}
	hasV4, hasV6 := false, false
	for _, ip := range leaf.IPAddresses {
		if ip.Equal(net.ParseIP("127.0.0.1")) {
			hasV4 = true
		}
		if ip.Equal(net.ParseIP("::1")) {
			hasV6 = true
		}
	}
	if !hasV4 || !hasV6 {
		t.Errorf("IPAddresses = %v, want 127.0.0.1 and ::1", leaf.IPAddresses)
	}

	// Validity: now-1h .. now+24h, with slack for the test's own timing.
	skew := after.Sub(before) + time.Minute
	if d := leaf.NotBefore.Sub(before.Add(-time.Hour)); d < -skew || d > skew {
		t.Errorf("NotBefore = %v, want about one hour before Start", leaf.NotBefore)
	}
	if d := leaf.NotAfter.Sub(before.Add(24 * time.Hour)); d < -skew || d > skew {
		t.Errorf("NotAfter = %v, want about 24 hours after Start", leaf.NotAfter)
	}
	if !leaf.NotAfter.After(leaf.NotBefore) {
		t.Errorf("NotAfter %v is not after NotBefore %v", leaf.NotAfter, leaf.NotBefore)
	}

	// The certificate verifies for its SANs when trusted as a root.
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		t.Fatal("AppendCertsFromPEM rejected the cert file")
	}
	for _, name := range []string{"localhost", "127.0.0.1", "::1"} {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: name}); err != nil {
			t.Errorf("Verify(%s) failed: %v", name, err)
		}
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: "example.com"}); err == nil {
		t.Error("Verify(example.com) succeeded, want hostname mismatch")
	}

	// The served certificate is the one written to CertOut, and a client
	// trusting only the file can use HTTP/2 and HTTP/3.
	conn, err := tls.Dial("tcp", srv.Addrs().TLS, &tls.Config{RootCAs: pool, ServerName: "localhost"})
	if err != nil {
		t.Fatalf("tls dial with file cert: %v", err)
	}
	served := conn.ConnectionState().PeerCertificates
	conn.Close()
	if len(served) == 0 || !bytes.Equal(served[0].Raw, leaf.Raw) {
		t.Fatal("served certificate differs from CertOut")
	}

	h2 := newH2Client(pool)
	if resp, body := get(t, h2, "https://"+srv.Addrs().TLS+"/cert"); resp.ProtoMajor != 2 || body != okBody {
		t.Fatalf("h2 request trusting CertOut = %s %q", resp.Proto, body)
	}
	h3 := newH3Client(t, pool)
	if resp, body := get(t, h3, "https://"+srv.Addrs().TLS+"/cert"); resp.ProtoMajor != 3 || body != okBody {
		t.Fatalf("h3 request trusting CertOut = %s %q", resp.Proto, body)
	}
}

func TestQuietAndOutSummary(t *testing.T) {
	var buf bytes.Buffer
	srv := startTestLab(t, func(cfg *Config) {
		cfg.Quiet = false
		cfg.Out = &buf
	})
	addrs := srv.Addrs()
	out := buf.String()
	for _, want := range []string{"squall lab listening:", addrs.HTTP1, addrs.TLS, addrs.UDP, "http/1.1", "http/3", "udp echo"} {
		if !strings.Contains(out, want) {
			t.Errorf("summary missing %q:\n%s", want, out)
		}
	}
	if got := FormatSummary(addrs); got != out {
		t.Errorf("Out summary differs from FormatSummary:\ngot:  %q\nwant: %q", out, got)
	}

	var quietBuf bytes.Buffer
	startTestLab(t, func(cfg *Config) {
		cfg.Quiet = true
		cfg.Out = &quietBuf
	})
	if quietBuf.Len() != 0 {
		t.Errorf("Quiet lab wrote %q to Out, want nothing", quietBuf.String())
	}
}

func TestContextCancelShutsDownAndReleasesPorts(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	srv, err := Start(ctx, Config{
		HTTP1Addr: "127.0.0.1:0",
		TLSAddr:   "127.0.0.1:0",
		UDPAddr:   "127.0.0.1:0",
		Quiet:     true,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()
	addrs := srv.Addrs()

	cancel()

	deadline := time.Now().Add(3 * time.Second)
	for {
		if portsFree(addrs) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("ports not released within 3s of context cancellation: %+v", addrs)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("Close after context cancel: %v", err)
	}
}

// portsFree reports whether all lab ports can be bound right now.
func portsFree(a Addrs) bool {
	for _, addr := range []string{a.HTTP1, a.TLS} {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return false
		}
		_ = ln.Close()
	}
	for _, addr := range []string{a.TLS, a.UDP} {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			return false
		}
		_ = pc.Close()
	}
	return true
}

func TestStartErrors(t *testing.T) {
	t.Run("canceled context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if srv, err := Start(ctx, Config{HTTP1Addr: "127.0.0.1:0", TLSAddr: "127.0.0.1:0", UDPAddr: "127.0.0.1:0", Quiet: true}); err == nil || srv != nil {
			if srv != nil {
				_ = srv.Close()
			}
			t.Fatalf("Start with canceled context = (%v, %v), want error", srv, err)
		}
	})

	t.Run("http1 address in use", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		if srv, err := Start(context.Background(), Config{HTTP1Addr: ln.Addr().String(), TLSAddr: "127.0.0.1:0", UDPAddr: "127.0.0.1:0", Quiet: true}); err == nil {
			_ = srv.Close()
			t.Fatal("Start succeeded on an occupied HTTP/1.1 address")
		}
	})

	t.Run("tls tcp address in use", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		if srv, err := Start(context.Background(), Config{HTTP1Addr: "127.0.0.1:0", TLSAddr: ln.Addr().String(), UDPAddr: "127.0.0.1:0", Quiet: true}); err == nil {
			_ = srv.Close()
			t.Fatal("Start succeeded on an occupied TLS address")
		}
	})

	t.Run("udp address in use", func(t *testing.T) {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		if srv, err := Start(context.Background(), Config{HTTP1Addr: "127.0.0.1:0", TLSAddr: "127.0.0.1:0", UDPAddr: pc.LocalAddr().String(), Quiet: true}); err == nil {
			_ = srv.Close()
			t.Fatal("Start succeeded on an occupied UDP address")
		}
	})

	t.Run("bad address", func(t *testing.T) {
		if srv, err := Start(context.Background(), Config{HTTP1Addr: "not-an-address", TLSAddr: "127.0.0.1:0", UDPAddr: "127.0.0.1:0", Quiet: true}); err == nil {
			_ = srv.Close()
			t.Fatal("Start succeeded with a malformed HTTP/1.1 address")
		}
		if srv, err := Start(context.Background(), Config{HTTP1Addr: "127.0.0.1:0", TLSAddr: "127.0.0.1:not-a-port", UDPAddr: "127.0.0.1:0", Quiet: true}); err == nil {
			_ = srv.Close()
			t.Fatal("Start succeeded with a malformed TLS address")
		}
	})

	t.Run("cert-out write failure", func(t *testing.T) {
		bad := filepath.Join(t.TempDir(), "missing-dir", "cert.pem")
		if srv, err := Start(context.Background(), Config{HTTP1Addr: "127.0.0.1:0", TLSAddr: "127.0.0.1:0", UDPAddr: "127.0.0.1:0", CertOut: bad, Quiet: true}); err == nil {
			_ = srv.Close()
			t.Fatal("Start succeeded although CertOut could not be written")
		}
	})
}

func TestStatsJSONShape(t *testing.T) {
	data, err := json.Marshal(Stats{
		HTTP1: RequestStats{Requests: 1, Bytes: 3},
		TLS:   RequestStats{Requests: 2, Bytes: 6},
		HTTP3: RequestStats{Requests: 3, Bytes: 9},
		UDP:   PacketStats{Packets: 4, Bytes: 12},
	})
	if err != nil {
		t.Fatal(err)
	}
	var top map[string]map[string]float64
	if err := json.Unmarshal(data, &top); err != nil {
		t.Fatalf("unmarshal %s: %v", data, err)
	}
	for _, section := range []string{"http1", "tls", "http3"} {
		entry, ok := top[section]
		if !ok {
			t.Errorf("missing section %q in %s", section, data)
			continue
		}
		if len(entry) != 2 {
			t.Errorf("section %q has keys %v, want exactly requests and bytes", section, entry)
		}
		if _, ok := entry["requests"]; !ok {
			t.Errorf("section %q missing requests key", section)
		}
		if _, ok := entry["bytes"]; !ok {
			t.Errorf("section %q missing bytes key", section)
		}
	}
	udp, ok := top["udp"]
	if !ok {
		t.Fatalf("missing udp section in %s", data)
	}
	if len(udp) != 2 {
		t.Errorf("udp section has keys %v, want exactly packets and bytes", udp)
	}
	if _, ok := udp["packets"]; !ok {
		t.Errorf("udp section missing packets key")
	}
	if _, ok := udp["bytes"]; !ok {
		t.Errorf("udp section missing bytes key")
	}
}

func TestConcurrentHTTP1Counts(t *testing.T) {
	srv := startTestLab(t, nil)
	base := "http://" + srv.Addrs().HTTP1

	const workers, perWorker = 16, 10
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			c := newH1Client(nil)
			for i := 0; i < perWorker; i++ {
				resp, err := c.Get(fmt.Sprintf("%s/w/%d/%d", base, w, i))
				if err != nil {
					errCh <- err
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					errCh <- fmt.Errorf("status %d", resp.StatusCode)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("request failed: %v", err)
	}

	want := Stats{HTTP1: RequestStats{Requests: workers * perWorker, Bytes: workers * perWorker * int64(len(okBody))}}
	if got := srv.Stats(); got != want {
		t.Fatalf("Stats = %+v, want %+v", got, want)
	}
}

func TestFormatSummary(t *testing.T) {
	a := Addrs{HTTP1: "127.0.0.1:1", TLS: "127.0.0.1:2", UDP: "127.0.0.1:3"}
	got := FormatSummary(a)
	for _, want := range []string{"http://127.0.0.1:1", "https://127.0.0.1:2", "udp://127.0.0.1:3"} {
		if !strings.Contains(got, want) {
			t.Errorf("FormatSummary missing %q:\n%s", want, got)
		}
	}
	if n := strings.Count(got, "https://127.0.0.1:2"); n != 2 {
		t.Errorf("FormatSummary lists the TLS/HTTP3 address %d times, want 2 (tls + http/3)", n)
	}
}

func TestListenTCPAndUDPErrors(t *testing.T) {
	if _, _, err := listenTCPAndUDP("127.0.0.1"); err == nil {
		t.Error("listenTCPAndUDP accepted an address without a port")
	}
	if _, _, err := listenTCPAndUDP("127.0.0.1:http"); err == nil {
		t.Error("listenTCPAndUDP accepted a non-numeric port")
	}
	ln, pc, err := listenTCPAndUDP("127.0.0.1:0")
	if err != nil {
		t.Fatalf("listenTCPAndUDP: %v", err)
	}
	defer ln.Close()
	defer pc.Close()
	_, tcpPort, _ := net.SplitHostPort(ln.Addr().String())
	_, udpPort, _ := net.SplitHostPort(pc.LocalAddr().String())
	if tcpPort != udpPort {
		t.Fatalf("tcp port %s != udp port %s", tcpPort, udpPort)
	}
}
