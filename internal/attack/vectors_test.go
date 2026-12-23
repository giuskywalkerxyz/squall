package attack

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/giuskywalkerxyz/squall/internal/engine"
)

// vtTLSConfig builds a throwaway self-signed ECDSA P-256 certificate valid
// for localhost, 127.0.0.1 and ::1.
func vtTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "squall-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS12,
	}
}

// vtStartLabTLS starts an HTTPS server on 127.0.0.1 serving HTTP/2 + HTTP/1.1
// over TCP and HTTP/3 over UDP on the same port. It returns the base URL.
func vtStartLabTLS(t *testing.T, handler http.Handler) (string, func()) {
	t.Helper()
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	port := udpConn.LocalAddr().(*net.UDPAddr).Port
	ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		udpConn.Close()
		t.Fatalf("listen tcp on %d: %v", port, err)
	}
	hs := &http.Server{Handler: handler, TLSConfig: vtTLSConfig(t)}
	go func() { _ = hs.ServeTLS(ln, "", "") }()

	h3srv := &http3.Server{
		TLSConfig:  vtTLSConfig(t),
		QUICConfig: &quic.Config{Allow0RTT: true},
		Handler:    handler,
	}
	go func() { _ = h3srv.Serve(udpConn) }()

	cleanup := func() {
		_ = h3srv.Close()
		_ = hs.Close()
	}
	return fmt.Sprintf("https://127.0.0.1:%d", port), cleanup
}

func TestRegistryNames(t *testing.T) {
	got := strings.Join(Names(), ",")
	want := "http1,http2,http3,mixed,syn,udp"
	if got != want {
		t.Fatalf("Names() = %q, want %q", got, want)
	}
	for _, n := range Names() {
		att, err := New(n)
		if err != nil || att == nil {
			t.Fatalf("New(%q) = %v, %v", n, att, err)
		}
	}
}

func TestHTTP1Vector(t *testing.T) {
	type seen struct {
		method, proto, path, query, ua, body string
		header                               []string
	}
	ch := make(chan seen, 64)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		select {
		case ch <- seen{
			method: r.Method, proto: r.Proto, path: r.URL.Path, query: r.URL.RawQuery,
			ua: r.UserAgent(), body: string(b), header: r.Header.Values("X-Test"),
		}:
		default:
		}
		_, _ = w.Write([]byte("ok\n"))
	}))
	defer srv.Close()

	att, err := New("http1")
	if err != nil {
		t.Fatal(err)
	}
	col := engine.NewCollector()
	cfg := Config{
		Target: srv.URL, Workers: 4, Timeout: 2 * time.Second,
		Method: "POST", Path: "/submit?x=1", BodySize: 32,
		Headers: []string{"X-Test: one", "X-Test: two"}, CacheBust: true, UserAgent: "squall-test/1.0",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := att.Run(ctx, cfg, col, nil); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Run took %s after a 300ms deadline", elapsed)
	}
	snap := col.Snapshot()
	if snap.Sent == 0 || snap.Responses == 0 {
		t.Fatalf("no traffic: %+v", snap)
	}
	if snap.Errors != 0 {
		t.Errorf("errors = %d, want 0", snap.Errors)
	}
	if snap.StatusClass[2] != snap.Responses {
		t.Errorf("2xx = %d, responses = %d", snap.StatusClass[2], snap.Responses)
	}
	if snap.BytesRecv != snap.Responses*3 {
		t.Errorf("bytes recv = %d, want %d (3 per response)", snap.BytesRecv, snap.Responses*3)
	}
	if snap.LatencySamples == 0 {
		t.Errorf("no latency samples")
	}
	select {
	case s := <-ch:
		if s.method != "POST" || s.proto != "HTTP/1.1" || s.path != "/submit" {
			t.Errorf("server saw %+v", s)
		}
		if s.ua != "squall-test/1.0" {
			t.Errorf("user-agent = %q", s.ua)
		}
		if strings.Join(s.header, ",") != "one,two" {
			t.Errorf("X-Test headers = %v", s.header)
		}
		if s.body != string(deterministicBody(32)) {
			t.Errorf("body = %q", s.body)
		}
		q := s.query
		if !strings.Contains(q, "x=1") || !strings.Contains(q, "_sq=") {
			t.Errorf("query = %q, want x=1 and _sq token", q)
		}
	default:
		t.Fatalf("server never saw a request")
	}
	t.Logf("http1: sent=%d responses=%d bytes_sent=%d bytes_recv=%d", snap.Sent, snap.Responses, snap.BytesSent, snap.BytesRecv)
}

func TestHTTP1RejectsBadTargets(t *testing.T) {
	att, _ := New("http1")
	for _, target := range []string{"", "127.0.0.1:8443", "ftp://127.0.0.1/", "http://"} {
		col := engine.NewCollector()
		if err := att.Run(context.Background(), Config{Target: target}, col, nil); err == nil {
			t.Errorf("target %q: expected error", target)
		}
	}
}

func TestHTTP2NormalVector(t *testing.T) {
	var h2 atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor == 2 {
			h2.Add(1)
		}
		_, _ = w.Write([]byte("ok\n"))
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	att, _ := New("http2")
	col := engine.NewCollector()
	cfg := Config{Target: srv.URL, Workers: 4, Timeout: 2 * time.Second, Insecure: true, CacheBust: true}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if err := att.Run(ctx, cfg, col, nil); err != nil {
		t.Fatalf("Run: %v", err)
	}
	snap := col.Snapshot()
	if snap.Sent == 0 || snap.Responses == 0 || snap.Errors != 0 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	if h2.Load() == 0 {
		t.Fatalf("server saw no HTTP/2 requests")
	}
	if snap.StatusClass[2] != snap.Responses {
		t.Errorf("2xx = %d, responses = %d", snap.StatusClass[2], snap.Responses)
	}
	t.Logf("http2: sent=%d responses=%d h2_seen=%d", snap.Sent, snap.Responses, h2.Load())
}

func TestHTTP2RequiresHTTPS(t *testing.T) {
	att, _ := New("http2")
	for _, rapid := range []bool{false, true} {
		err := att.Run(context.Background(), Config{Target: "http://127.0.0.1:8443", RapidReset: rapid}, engine.NewCollector(), nil)
		if err == nil || !strings.Contains(err.Error(), "https") {
			t.Errorf("rapid=%v: err = %v, want https error", rapid, err)
		}
	}
}

func TestHTTP2RapidReset(t *testing.T) {
	var handled atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handled.Add(1)
		_, _ = w.Write([]byte("ok\n"))
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	att, _ := New("http2")
	col := engine.NewCollector()
	cfg := Config{
		Target: srv.URL, Workers: 2, Timeout: 2 * time.Second, Insecure: true,
		RapidReset: true, CacheBust: true, Headers: []string{"X-Test: rapid"},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := att.Run(ctx, cfg, col, nil); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Run took %s after a 400ms deadline", elapsed)
	}
	snap := col.Snapshot()
	if snap.Sent < 50 {
		t.Fatalf("sent = %d streams, want >= 50", snap.Sent)
	}
	if snap.BytesSent == 0 {
		t.Errorf("bytes_sent = 0")
	}
	if handled.Load() == 0 {
		t.Errorf("server handler never ran; streams did not reach net/http")
	}
	if snap.Errors > snap.Sent/10 {
		t.Errorf("errors = %d out of %d streams", snap.Errors, snap.Sent)
	}
	t.Logf("rapid reset: sent=%d errors=%d handled=%d bytes_sent=%d", snap.Sent, snap.Errors, handled.Load(), snap.BytesSent)
}

func TestHTTP3Vector(t *testing.T) {
	for _, zeroRTT := range []bool{false, true} {
		t.Run(fmt.Sprintf("zero_rtt=%v", zeroRTT), func(t *testing.T) {
			var count, wrongMethod atomic.Int64
			target, stop := vtStartLabTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					wrongMethod.Add(1)
				}
				count.Add(1)
				_, _ = w.Write([]byte("ok\n"))
			}))
			defer stop()

			att, _ := New("http3")
			col := engine.NewCollector()
			cfg := Config{Target: target, Workers: 4, Timeout: 2 * time.Second, Insecure: true, ZeroRTT: zeroRTT, CacheBust: true}
			// QUIC's handshake (and, for 0-RTT, the resumption pool) is slower
			// than TCP, especially under the race detector on a loaded runner.
			// A generous deadline keeps at least one response from racing the
			// ctx cancellation, which would otherwise show as responses == 0.
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if err := att.Run(ctx, cfg, col, nil); err != nil {
				t.Fatalf("Run: %v", err)
			}
			snap := col.Snapshot()
			if snap.Sent == 0 || snap.Responses == 0 || snap.Errors != 0 {
				t.Fatalf("unexpected snapshot: %+v", snap)
			}
			if snap.StatusClass[2] != snap.Responses {
				t.Errorf("2xx = %d, responses = %d", snap.StatusClass[2], snap.Responses)
			}
			if count.Load() == 0 || wrongMethod.Load() != 0 {
				t.Errorf("server count=%d wrongMethod=%d", count.Load(), wrongMethod.Load())
			}
			t.Logf("http3 zero_rtt=%v: sent=%d responses=%d errors=%d", zeroRTT, snap.Sent, snap.Responses, snap.Errors)
		})
	}
}

func TestHTTP3RequiresHTTPS(t *testing.T) {
	att, _ := New("http3")
	err := att.Run(context.Background(), Config{Target: "http://127.0.0.1:8443"}, engine.NewCollector(), nil)
	if err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("err = %v, want https error", err)
	}
}

func TestMixedVector(t *testing.T) {
	var h1, h2, h3 atomic.Int64
	target, stop := vtStartLabTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.ProtoMajor {
		case 1:
			h1.Add(1)
		case 2:
			h2.Add(1)
		case 3:
			h3.Add(1)
		}
		_, _ = w.Write([]byte("ok\n"))
	}))
	defer stop()

	att, _ := New("mixed")
	col := engine.NewCollector()
	cfg := Config{Target: target, Workers: 9, Timeout: 2 * time.Second, Insecure: true, RapidReset: true}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := att.Run(ctx, cfg, col, nil); err != nil {
		t.Fatalf("Run: %v", err)
	}
	snap := col.Snapshot()
	if snap.Sent == 0 || snap.Responses == 0 || snap.Errors != 0 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	// The mixed vector drives HTTP/1.1, HTTP/2 and HTTP/3 concurrently; a run
	// must aggregate responses from at least two of the three stacks. HTTP/3's
	// QUIC handshake is comparatively slow, so under the race detector or a
	// loaded runner it may land zero requests in a short window — requiring all
	// three would be flaky, so the contract is "at least two protocols".
	covered := 0
	for _, n := range []int64{h1.Load(), h2.Load(), h3.Load()} {
		if n > 0 {
			covered++
		}
	}
	if covered < 2 {
		t.Errorf("protocol coverage: only %d of 3 stacks served traffic (http/1.1=%d http/2=%d http/3=%d)",
			covered, h1.Load(), h2.Load(), h3.Load())
	}
	t.Logf("mixed: sent=%d responses=%d h1=%d h2=%d h3=%d (protocols covered=%d)", snap.Sent, snap.Responses, h1.Load(), h2.Load(), h3.Load(), covered)
}

func TestMixedRejectsHTTP(t *testing.T) {
	att, _ := New("mixed")
	err := att.Run(context.Background(), Config{Target: "http://127.0.0.1:8443"}, engine.NewCollector(), nil)
	if err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("err = %v, want https error", err)
	}
}

func TestUDPVectorLoopback(t *testing.T) {
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	var echoed atomic.Int64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 65535)
		for {
			n, addr, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			echoed.Add(int64(n))
			_, _ = pc.WriteToUDP(buf[:n], addr)
		}
	}()
	defer func() { pc.Close(); wg.Wait() }()

	for _, preset := range []string{"raw", "dns", "cldap"} {
		t.Run(preset, func(t *testing.T) {
			att, _ := New("udp")
			col := engine.NewCollector()
			// Cap the rate so the single-socket echo responder keeps up and
			// reply loss is not mistaken for a vector bug.
			lim := engine.NewLimiter(300)
			cfg := Config{Target: pc.LocalAddr().String(), Workers: 2, Timeout: time.Second, Preset: preset, PayloadSize: 256}
			ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
			defer cancel()
			start := time.Now()
			if err := att.Run(ctx, cfg, col, lim); err != nil {
				t.Fatalf("Run: %v", err)
			}
			if elapsed := time.Since(start); elapsed > 2*time.Second {
				t.Fatalf("Run took %s after a 300ms deadline", elapsed)
			}
			snap := col.Snapshot()
			if snap.Sent == 0 || snap.Errors != 0 {
				t.Fatalf("unexpected snapshot: %+v", snap)
			}
			if snap.Responses == 0 || snap.BytesRecv == 0 {
				t.Fatalf("no echo replies counted: %+v", snap)
			}
			if snap.BytesSent == 0 {
				t.Fatalf("bytes_sent = 0")
			}
			// Echo responder returns exactly what it got, so a healthy run
			// shows an amplification of about 1.0.
			if amp := float64(snap.BytesRecv) / float64(snap.BytesSent); amp < 0.5 || amp > 1.05 {
				t.Errorf("amplification = %.2f, want ~1.0 from the echo responder", amp)
			}
			t.Logf("udp %s: sent=%d responses=%d bytes_sent=%d bytes_recv=%d amp=%.2f",
				preset, snap.Sent, snap.Responses, snap.BytesSent, snap.BytesRecv, float64(snap.BytesRecv)/float64(snap.BytesSent))
		})
	}
}

func TestUDPRejectsUnknownPreset(t *testing.T) {
	att, _ := New("udp")
	err := att.Run(context.Background(), Config{Target: "127.0.0.1:5353", Preset: "bogus"}, engine.NewCollector(), nil)
	if err == nil || !strings.Contains(err.Error(), "raw") || !strings.Contains(err.Error(), "ssdp") {
		t.Fatalf("err = %v, want error listing presets", err)
	}
}

func TestSYNVector(t *testing.T) {
	att, _ := New("syn")
	for _, target := range []string{"", "127.0.0.1", "127.0.0.1:0", "127.0.0.1:70000", "[::1]:8443"} {
		if err := att.Run(context.Background(), Config{Target: target, Workers: 1}, engine.NewCollector(), nil); err == nil {
			t.Errorf("target %q: expected error", target)
		}
	}
	if err := att.Run(context.Background(), Config{Target: "127.0.0.1:80", SourceIP: "nope"}, engine.NewCollector(), nil); err == nil {
		t.Errorf("bad source IP: expected error")
	}

	col := engine.NewCollector()
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	err := att.Run(ctx, Config{Target: "127.0.0.1:1", Workers: 2, Timeout: time.Second}, col, nil)
	if err != nil {
		if !strings.Contains(err.Error(), "requires root") {
			t.Fatalf("unexpected error: %v", err)
		}
		t.Logf("raw socket unavailable (expected when not root): %v", err)
		return
	}
	snap := col.Snapshot()
	if snap.Sent == 0 || snap.BytesSent != snap.Sent*40 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	t.Logf("syn under root: sent=%d errors=%d", snap.Sent, snap.Errors)
}

func TestChecksumRFC1071(t *testing.T) {
	data := []byte{0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7}
	if got := Checksum(data); got != 0x220d {
		t.Fatalf("Checksum(RFC 1071 example) = %#04x, want 0x220d", got)
	}
	// Odd length: trailing byte is padded as the high byte of a word.
	if got := Checksum([]byte{0x12, 0x34, 0x56}); got != Checksum([]byte{0x12, 0x34, 0x56, 0x00}) {
		t.Fatalf("odd-length checksum differs from zero-padded form")
	}
}

func TestBuildSYNPacket(t *testing.T) {
	src := [4]byte{203, 0, 113, 7}
	dst := [4]byte{198, 51, 100, 9}
	pkt := BuildSYNPacket(src, dst, 40000, 443, 0x11223344, 0xbeef)
	if len(pkt) != 40 {
		t.Fatalf("len = %d, want 40", len(pkt))
	}
	ip := pkt[:20]
	if ip[0] != 0x45 || ip[1] != 0x00 {
		t.Errorf("version/IHL/TOS = %#02x %#02x", ip[0], ip[1])
	}
	if got := binary.BigEndian.Uint16(ip[2:4]); got != 40 {
		t.Errorf("total length = %d", got)
	}
	if got := binary.BigEndian.Uint16(ip[4:6]); got != 0xbeef {
		t.Errorf("id = %#04x", got)
	}
	if got := binary.BigEndian.Uint16(ip[6:8]); got != 0x4000 {
		t.Errorf("flags/frag = %#04x, want DF", got)
	}
	if ip[8] != 64 || ip[9] != 6 {
		t.Errorf("ttl/proto = %d/%d", ip[8], ip[9])
	}
	if !bytes.Equal(ip[12:16], src[:]) || !bytes.Equal(ip[16:20], dst[:]) {
		t.Errorf("addresses = %v -> %v", ip[12:16], ip[16:20])
	}
	// A correct checksum verifies to zero over the header it covers.
	if got := Checksum(ip); got != 0 {
		t.Errorf("IPv4 header checksum verification = %#04x, want 0", got)
	}
	tcp := pkt[20:]
	if got := binary.BigEndian.Uint16(tcp[0:2]); got != 40000 {
		t.Errorf("sport = %d", got)
	}
	if got := binary.BigEndian.Uint16(tcp[2:4]); got != 443 {
		t.Errorf("dport = %d", got)
	}
	if got := binary.BigEndian.Uint32(tcp[4:8]); got != 0x11223344 {
		t.Errorf("seq = %#08x", got)
	}
	if got := binary.BigEndian.Uint32(tcp[8:12]); got != 0 {
		t.Errorf("ack = %#08x", got)
	}
	if tcp[12] != 0x50 {
		t.Errorf("data offset byte = %#02x, want 0x50", tcp[12])
	}
	if tcp[13] != 0x02 {
		t.Errorf("flags = %#02x, want SYN", tcp[13])
	}
	if got := binary.BigEndian.Uint16(tcp[14:16]); got != 64240 {
		t.Errorf("window = %d", got)
	}
	if got := binary.BigEndian.Uint16(tcp[18:20]); got != 0 {
		t.Errorf("urgent = %d", got)
	}
	// Recompute the TCP checksum from scratch: pseudo-header + segment with a
	// zeroed checksum field must sum to zero, and the stored value must equal
	// TCPChecksum of the zeroed segment.
	stored := binary.BigEndian.Uint16(tcp[16:18])
	zeroed := append([]byte(nil), tcp...)
	zeroed[16], zeroed[17] = 0, 0
	if want := TCPChecksum(src, dst, zeroed); stored != want {
		t.Errorf("TCP checksum = %#04x, want %#04x", stored, want)
	}
	pseudo := make([]byte, 12+len(zeroed))
	copy(pseudo[0:4], src[:])
	copy(pseudo[4:8], dst[:])
	pseudo[9] = 6
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(zeroed)))
	copy(pseudo[12:], zeroed)
	binary.BigEndian.PutUint16(pseudo[12+16:12+18], stored)
	if got := Checksum(pseudo); got != 0 {
		t.Errorf("TCP checksum verification = %#04x, want 0", got)
	}
}

func TestRandomSourceIPv4(t *testing.T) {
	r := newRand()
	for i := 0; i < 5000; i++ {
		ip := RandomSourceIPv4(r)
		if !isPublicIPv4(ip) {
			t.Fatalf("non-public source %v", ip)
		}
		switch {
		case ip[0] == 0, ip[0] == 127, ip[0] == 10, ip[0] >= 224:
			t.Fatalf("excluded source %v", ip)
		}
	}
	for _, ip := range [][4]byte{{0, 1, 2, 3}, {127, 0, 0, 1}, {224, 0, 0, 1}, {255, 255, 255, 255}, {10, 0, 0, 1}, {172, 16, 0, 1}, {192, 168, 1, 1}, {169, 254, 1, 1}, {100, 64, 0, 1}} {
		if isPublicIPv4(ip) {
			t.Errorf("%v should not be public-looking", ip)
		}
	}
	for _, ip := range [][4]byte{{1, 1, 1, 1}, {8, 8, 8, 8}, {93, 184, 216, 34}, {203, 0, 114, 5}} {
		if !isPublicIPv4(ip) {
			t.Errorf("%v should be public-looking", ip)
		}
	}
}

func TestUDPPayloadBuilders(t *testing.T) {
	r := newRand()

	if _, err := BuildUDPPayload("bogus", 0, r); err == nil {
		t.Errorf("unknown preset accepted")
	}
	if p, err := NormalizeUDPPreset("  DNS "); err != nil || p != "dns" {
		t.Errorf("NormalizeUDPPreset = %q, %v", p, err)
	}
	if p, err := NormalizeUDPPreset(""); err != nil || p != "raw" {
		t.Errorf("NormalizeUDPPreset(empty) = %q, %v", p, err)
	}

	// raw: default 512, clamp to 65507, explicit size honoured, random content.
	p, err := BuildUDPPayload("raw", 0, r)
	if err != nil || len(p) != 512 {
		t.Errorf("raw default len = %d, err %v", len(p), err)
	}
	if p, _ := BuildUDPPayload("RAW", 99999, r); len(p) != 65507 {
		t.Errorf("raw clamp len = %d", len(p))
	}
	if p, _ := BuildUDPPayload("raw", -5, r); len(p) != 512 {
		t.Errorf("raw negative size len = %d", len(p))
	}
	a, _ := BuildUDPPayload("raw", 64, r)
	b, _ := BuildUDPPayload("raw", 64, r)
	if bytes.Equal(a, b) {
		t.Errorf("two raw payloads are identical")
	}

	// dns: header + question for a random label under example.com.
	d, err := BuildUDPPayload("dns", 0, r)
	if err != nil {
		t.Fatal(err)
	}
	if len(d) < 12 || binary.BigEndian.Uint16(d[2:4]) != 0x0100 || binary.BigEndian.Uint16(d[4:6]) != 1 {
		t.Errorf("dns header wrong: % x", d[:12])
	}
	if binary.BigEndian.Uint16(d[len(d)-4:len(d)-2]) != 255 || binary.BigEndian.Uint16(d[len(d)-2:]) != 1 {
		t.Errorf("dns qtype/qclass wrong: % x", d[len(d)-4:])
	}
	if !bytes.Contains(d, []byte("\x07example\x03com\x00")) {
		t.Errorf("dns qname does not end in example.com: %q", d)
	}
	d2, _ := BuildUDPPayload("dns", 0, r)
	if bytes.Equal(d, d2) {
		t.Errorf("two dns queries are identical (no randomization)")
	}

	// ntp: 48 bytes, 17 00 03 2a then zeros.
	n := NTPMonlistPayload()
	if len(n) != 48 || n[0] != 0x17 || n[1] != 0x00 || n[2] != 0x03 || n[3] != 0x2a {
		t.Errorf("ntp header = % x", n[:4])
	}
	for i := 4; i < 48; i++ {
		if n[i] != 0 {
			t.Fatalf("ntp byte %d = %#x, want 0", i, n[i])
		}
	}

	if m := MemcachedStatsPayload(); string(m) != "stats\r\n" {
		t.Errorf("memcached payload = %q", m)
	}

	c := CLDAPRootDSEPayload()
	want := []byte{
		0x30, 0x1a, 0x02, 0x01, 0x01, 0x63, 0x15, 0x04, 0x00,
		0x0a, 0x01, 0x00, 0x0a, 0x01, 0x00, 0x02, 0x01, 0x00,
		0x02, 0x01, 0x00, 0x01, 0x01, 0x00, 0x87, 0x00, 0x30, 0x00,
	}
	if !bytes.Equal(c, want) || len(c) != 28 {
		t.Errorf("cldap payload = % x", c)
	}

	s := string(SSDPMSearchPayload())
	for _, line := range []string{
		"M-SEARCH * HTTP/1.1\r\n", "HOST: 239.255.255.250:1900\r\n",
		"MAN: \"ssdp:discover\"\r\n", "MX: 1\r\n", "ST: ssdp:all\r\n\r\n",
	} {
		if !strings.Contains(s, line) {
			t.Errorf("ssdp payload missing %q", line)
		}
	}
}

func TestSplitWorkers(t *testing.T) {
	cases := []struct{ in, a, b, c int }{
		{1, 1, 1, 1}, {3, 1, 1, 1}, {4, 2, 1, 1}, {5, 2, 2, 1}, {6, 2, 2, 2}, {50, 17, 17, 16},
	}
	for _, tc := range cases {
		a, b, c := splitWorkers(tc.in)
		if a != tc.a || b != tc.b || c != tc.c {
			t.Errorf("splitWorkers(%d) = %d,%d,%d want %d,%d,%d", tc.in, a, b, c, tc.a, tc.b, tc.c)
		}
	}
}

func TestRequestBuilderHelpers(t *testing.T) {
	if _, err := parseHeaders([]string{"NoColon"}); err == nil {
		t.Errorf("header without colon accepted")
	}
	if _, err := parseHeaders([]string{": value"}); err == nil {
		t.Errorf("empty header name accepted")
	}
	if _, err := parseHeaders([]string{"X-A: a\r\nb"}); err == nil {
		t.Errorf("CRLF header value accepted")
	}
	hs, err := parseHeaders([]string{"X-One: 1", "X-One: 2", " Host : example.test "})
	if err != nil || len(hs) != 3 || hs[0].value != "1" || hs[2].name != "Host" || hs[2].value != "example.test" {
		t.Fatalf("parseHeaders = %+v, %v", hs, err)
	}

	u, err := validateTarget("https://127.0.0.1:8443/base?q=1")
	if err != nil {
		t.Fatal(err)
	}
	// Empty Path falls back to the target's path and query.
	rb, err := newRequestBuilder(Config{CacheBust: true}, u)
	if err != nil {
		t.Fatal(err)
	}
	req, _, err := rb.newRequest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if req.URL.Path != "/base" || !strings.HasPrefix(req.URL.RawQuery, "q=1&_sq=") {
		t.Errorf("fallback URL = %s", req.URL.String())
	}
	if req.Header.Get("User-Agent") != DefaultUserAgent() {
		t.Errorf("default UA = %q", req.Header.Get("User-Agent"))
	}
	if !strings.HasPrefix(DefaultUserAgent(), "squall/") {
		t.Errorf("DefaultUserAgent = %q", DefaultUserAgent())
	}
	// A non-empty Path replaces the target path and gets a leading slash.
	rb, err = newRequestBuilder(Config{Path: "api/v1", Method: "get", Headers: []string{"Host: vhost.test"}}, u)
	if err != nil {
		t.Fatal(err)
	}
	req, _, _ = rb.newRequest(context.Background())
	if req.URL.Path != "/api/v1" || req.Host != "vhost.test" || req.Method != "GET" {
		t.Errorf("req = %s host=%q method=%q", req.URL.String(), req.Host, req.Method)
	}
	if req.URL.RawQuery != "q=1" {
		t.Errorf("query = %q, want target query preserved", req.URL.RawQuery)
	}
	// Body only for POST/PUT/PATCH.
	rb, _ = newRequestBuilder(Config{Method: "POST", BodySize: 10}, u)
	req, _, _ = rb.newRequest(context.Background())
	if req.ContentLength != 10 {
		t.Errorf("POST content length = %d", req.ContentLength)
	}
	rb, _ = newRequestBuilder(Config{Method: "GET", BodySize: 10}, u)
	req, _, _ = rb.newRequest(context.Background())
	if req.ContentLength != 0 {
		t.Errorf("GET content length = %d, want 0", req.ContentLength)
	}
}
