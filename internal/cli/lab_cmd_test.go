package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/giuskywalkerxyz/squall/internal/lab"
)

func TestLabFlagDefaults(t *testing.T) {
	fs, lf := newLabFlagSet()
	if err := fs.Parse(nil); err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if lf.http1Addr != "127.0.0.1:8080" {
		t.Errorf("--http1-addr default = %q, want 127.0.0.1:8080", lf.http1Addr)
	}
	if lf.tlsAddr != "127.0.0.1:8443" {
		t.Errorf("--tls-addr default = %q, want 127.0.0.1:8443", lf.tlsAddr)
	}
	if lf.udpAddr != "127.0.0.1:5353" {
		t.Errorf("--udp-addr default = %q, want 127.0.0.1:5353", lf.udpAddr)
	}
	if lab.DefaultHTTP1Addr != "127.0.0.1:8080" || lab.DefaultTLSAddr != "127.0.0.1:8443" || lab.DefaultUDPAddr != "127.0.0.1:5353" {
		t.Errorf("lab defaults changed: %q %q %q", lab.DefaultHTTP1Addr, lab.DefaultTLSAddr, lab.DefaultUDPAddr)
	}
	if lf.certOut != "" || lf.quiet {
		t.Errorf("--cert-out/--quiet defaults = %q/%v, want empty/false", lf.certOut, lf.quiet)
	}
}

func TestLabFlagParsing(t *testing.T) {
	fs, lf := newLabFlagSet()
	err := fs.Parse([]string{
		"--http1-addr", "127.0.0.1:18080",
		"--tls-addr", "127.0.0.1:18443",
		"--udp-addr", "127.0.0.1:15353",
		"--cert-out", "/tmp/lab-cert.pem",
		"--quiet",
	})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if lf.http1Addr != "127.0.0.1:18080" || lf.tlsAddr != "127.0.0.1:18443" || lf.udpAddr != "127.0.0.1:15353" {
		t.Errorf("addresses = %q %q %q", lf.http1Addr, lf.tlsAddr, lf.udpAddr)
	}
	if lf.certOut != "/tmp/lab-cert.pem" || !lf.quiet {
		t.Errorf("certOut/quiet = %q/%v, want /tmp/lab-cert.pem/true", lf.certOut, lf.quiet)
	}
}

func TestRunLabUntilContextCanceled(t *testing.T) {
	certPath := filepath.Join(t.TempDir(), "cert.pem")
	lf := &labFlags{
		http1Addr: "127.0.0.1:0",
		tlsAddr:   "127.0.0.1:0",
		udpAddr:   "127.0.0.1:0",
		certOut:   certPath,
	}

	var out syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	codeCh := make(chan int, 1)
	go func() {
		codeCh <- runLab(ctx, lf, &out, &out)
	}()

	summary := waitFor(t, &out, "press Ctrl-C to stop", 3*time.Second)
	for _, want := range []string{
		"squall lab listening:",
		"http/1.1  http://127.0.0.1:",
		"tls       https://127.0.0.1:",
		"(HTTP/2 + HTTP/1.1)",
		"http/3    https://127.0.0.1:",
		"(QUIC over UDP)",
		"udp echo  udp://127.0.0.1:",
	} {
		if !strings.Contains(summary, want) {
			t.Errorf("lab summary missing %q:\n%s", want, summary)
		}
	}
	// The ephemeral HTTP/1.1 and TLS ports are reported as resolved ports,
	// not as :0, and HTTP/3 shares the TLS port.
	var http1Port, tlsPort string
	for _, line := range strings.Split(summary, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "http/1.1":
			http1Port = fields[1][len("http://127.0.0.1:"):]
		case "tls":
			tlsPort = fields[1][len("https://127.0.0.1:"):]
		case "http/3":
			if got := fields[1][len("https://127.0.0.1:"):]; got != tlsPort {
				t.Errorf("http/3 port %q != tls port %q", got, tlsPort)
			}
		}
	}
	if http1Port == "" || http1Port == "0" || tlsPort == "" || tlsPort == "0" {
		t.Errorf("summary does not show resolved ports (http1=%q tls=%q):\n%s", http1Port, tlsPort, summary)
	}
	if _, err := os.Stat(certPath); err != nil {
		t.Errorf("--cert-out file was not written: %v", err)
	}

	cancel()
	select {
	case code := <-codeCh:
		if code != ExitOK {
			t.Fatalf("runLab exit = %d, want %d; output:\n%s", code, ExitOK, out.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runLab did not return within 5s of context cancellation")
	}
	if strings.Contains(out.String(), "shutdown") {
		t.Errorf("clean lab shutdown reported an error:\n%s", out.String())
	}
}

func TestRunLabQuiet(t *testing.T) {
	lf := &labFlags{http1Addr: "127.0.0.1:0", tlsAddr: "127.0.0.1:0", udpAddr: "127.0.0.1:0", quiet: true}
	var out syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	codeCh := make(chan int, 1)
	go func() { codeCh <- runLab(ctx, lf, &out, &out) }()

	// Give the lab a moment to bind, then cancel; nothing should be printed.
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case code := <-codeCh:
		if code != ExitOK {
			t.Fatalf("runLab exit = %d, want 0; output: %q", code, out.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runLab did not return after cancellation")
	}
	if got := out.String(); got != "" {
		t.Errorf("--quiet lab printed %q, want nothing", got)
	}
}

func TestRunLabStartFailure(t *testing.T) {
	lf := &labFlags{http1Addr: "not-an-address", tlsAddr: "127.0.0.1:0", udpAddr: "127.0.0.1:0"}
	var stdout, stderr bytes.Buffer
	code := runLab(context.Background(), lf, &stdout, &stderr)
	if code != ExitError {
		t.Fatalf("exit = %d, want %d", code, ExitError)
	}
	if !strings.Contains(stderr.String(), "squall lab: ") {
		t.Errorf("stderr = %q, want a squall lab error", stderr.String())
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout = %q, want empty when the lab fails to start", stdout.String())
	}
}
