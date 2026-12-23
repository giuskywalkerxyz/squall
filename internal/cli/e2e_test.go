package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/giuskywalkerxyz/squall/internal/lab"
)

// startE2ELab starts a real lab on ephemeral loopback ports and returns it.
// Every e2e test drives the actual vectors through Main against this lab, so a
// green run proves the binary end-to-end, not just its parts.
func startE2ELab(t *testing.T) *lab.Server {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv, err := lab.Start(ctx, lab.Config{
		HTTP1Addr: "127.0.0.1:0",
		TLSAddr:   "127.0.0.1:0",
		UDPAddr:   "127.0.0.1:0",
		Quiet:     true,
	})
	if err != nil {
		t.Fatalf("lab.Start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}

// runMainJSON runs Main with --json --quiet and decodes the stdout report.
func runMainJSON(t *testing.T, args ...string) (Report, int, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	full := append(args, "--json", "--quiet")
	code := Main(full, &stdout, &stderr)
	var rep Report
	if stdout.Len() > 0 {
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("stdout is not a JSON report (exit %d, stderr %q): %v\n%s", code, stderr.String(), err, stdout.String())
		}
	}
	return rep, code, stderr.String()
}

func TestE2EHTTPVectorsAgainstLab(t *testing.T) {
	srv := startE2ELab(t)
	addrs := srv.Addrs()
	tlsURL := "https://" + addrs.TLS
	plainURL := "http://" + addrs.HTTP1

	cases := []struct {
		vector string
		target string
		extra  []string
	}{
		{"http1", plainURL, nil},                  // plaintext HTTP/1.1
		{"http1", tlsURL, []string{"--insecure"}}, // HTTP/1.1 over TLS
		{"http2", tlsURL, []string{"--insecure"}}, // HTTP/2 over TLS
		{"http3", tlsURL, []string{"--insecure"}}, // HTTP/3 over QUIC
		{"mixed", tlsURL, []string{"--insecure"}}, // all three at once
	}
	for _, tc := range cases {
		name := tc.vector
		if strings.HasPrefix(tc.target, "https") {
			name += "_tls"
		} else {
			name += "_plain"
		}
		t.Run(name, func(t *testing.T) {
			// 700ms gives the QUIC-based vectors (http3, mixed) time to finish
			// their handshake and land responses even under the race detector.
			args := append([]string{tc.vector, "--target", tc.target, "--duration", "700ms", "--workers", "8"}, tc.extra...)
			start := time.Now()
			rep, code, stderr := runMainJSON(t, args...)
			// Generous guard: only a true hang should trip it. A tight bound is
			// flaky because the whole suite runs under -race and can starve the
			// CPU; the actual run length is enforced by the ctx deadline inside.
			if elapsed := time.Since(start); elapsed > 15*time.Second {
				t.Errorf("run took %s after a 700ms deadline", elapsed)
			}
			if code != ExitOK {
				t.Fatalf("exit = %d, want 0 (stderr %q)", code, stderr)
			}
			if rep.Vector != tc.vector || rep.Target != tc.target {
				t.Errorf("report identity = %s/%s, want %s/%s", rep.Vector, rep.Target, tc.vector, tc.target)
			}
			if rep.Sent == 0 || rep.Responses == 0 {
				t.Fatalf("no traffic: sent=%d responses=%d errors=%d", rep.Sent, rep.Responses, rep.Errors)
			}
			if rep.StatusClass["2xx"] == 0 {
				t.Errorf("no 2xx responses: status_class=%v", rep.StatusClass)
			}
			if rep.SuccessRate <= 0 {
				t.Errorf("success_rate = %v, want > 0", rep.SuccessRate)
			}
			t.Logf("%s: sent=%d responses=%d errors=%d 2xx=%d rps=%.0f",
				name, rep.Sent, rep.Responses, rep.Errors, rep.StatusClass["2xx"], rep.RequestsPerSecond)
		})
	}
}

func TestE2EUDPAgainstLab(t *testing.T) {
	srv := startE2ELab(t)
	udpAddr := srv.Addrs().UDP

	for _, preset := range []string{"raw", "dns", "ntp", "memcached", "cldap", "ssdp"} {
		t.Run(preset, func(t *testing.T) {
			rep, code, stderr := runMainJSON(t,
				"udp", "--target", udpAddr, "--preset", preset,
				"--duration", "350ms", "--workers", "2", "--rate", "400", "--payload-size", "128")
			if code != ExitOK {
				t.Fatalf("exit = %d, want 0 (stderr %q)", code, stderr)
			}
			if rep.Sent == 0 {
				t.Fatalf("nothing sent: %+v", rep)
			}
			if rep.Responses == 0 || rep.BytesReceived == 0 {
				t.Fatalf("echo responder replies not counted: responses=%d bytes_recv=%d", rep.Responses, rep.BytesReceived)
			}
			if rep.Amplification == nil {
				t.Fatalf("udp report missing amplification")
			}
			if *rep.Amplification <= 0 {
				t.Errorf("amplification = %v, want > 0", *rep.Amplification)
			}
			if rep.Errors != 0 {
				t.Errorf("errors = %d, want 0 against a loopback echo responder", rep.Errors)
			}
			t.Logf("udp %s: sent=%d responses=%d amp=%.2f", preset, rep.Sent, rep.Responses, *rep.Amplification)
		})
	}
}

// Rapid reset opens streams and cancels them immediately; the server never
// returns a response body, so the run reports sent streams and zero responses.
func TestE2ERapidResetAgainstLab(t *testing.T) {
	srv := startE2ELab(t)
	tlsURL := "https://" + srv.Addrs().TLS

	rep, code, stderr := runMainJSON(t,
		"http2", "--target", tlsURL, "--insecure", "--rapid-reset",
		"--duration", "400ms", "--workers", "2")
	if code != ExitOK {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, stderr)
	}
	if rep.Sent == 0 {
		t.Fatalf("rapid reset sent no streams: %+v", rep)
	}
	if rep.Responses != 0 {
		t.Errorf("rapid reset responses = %d, want 0 (streams are cancelled before any body)", rep.Responses)
	}
	if rep.BytesSent == 0 {
		t.Errorf("bytes_sent = 0, want > 0")
	}
	// Go's net/http2 server mitigates CVE-2023-44487 by closing a connection
	// that resets too many streams, so an occasional reconnect error is
	// expected; a healthy run keeps them well below the stream count.
	if rep.Errors > rep.Sent/4 {
		t.Errorf("errors = %d out of %d streams, want a small fraction", rep.Errors, rep.Sent)
	}
	t.Logf("rapid reset: sent=%d responses=%d errors=%d bytes_sent=%d", rep.Sent, rep.Responses, rep.Errors, rep.BytesSent)
}

// The global --rate cap must bound how many units a run dispatches. A generous
// bound keeps the test stable on a loaded runner while still catching a broken
// limiter that ignores the cap entirely.
func TestE2ERateCapNotExceeded(t *testing.T) {
	srv := startE2ELab(t)
	plainURL := "http://" + srv.Addrs().HTTP1

	const rate = 200
	rep, code, stderr := runMainJSON(t,
		"http1", "--target", plainURL, "--rate", "200", "--duration", "1s", "--workers", "50")
	if code != ExitOK {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, stderr)
	}
	if rep.Sent == 0 {
		t.Fatalf("nothing sent under a rate cap: %+v", rep)
	}
	// rate 200/s for ~1s should stay well under 2x the cap.
	if rep.Sent > 2*rate {
		t.Errorf("sent = %d with --rate %d over 1s, want <= %d (cap not honoured)", rep.Sent, rate, 2*rate)
	}
	t.Logf("rate cap: sent=%d over 1s at rate=%d", rep.Sent, rate)
}

// A run must finish promptly when its deadline elapses rather than hanging.
func TestE2EDeadlineCleanFinish(t *testing.T) {
	srv := startE2ELab(t)
	plainURL := "http://" + srv.Addrs().HTTP1

	start := time.Now()
	rep, code, stderr := runMainJSON(t, "http1", "--target", plainURL, "--duration", "200ms", "--workers", "8")
	elapsed := time.Since(start)
	if code != ExitOK {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, stderr)
	}
	// Generous guard against a hang; the 200ms deadline is enforced in-process.
	// A tight wall-clock bound flakes when the full -race suite starves the CPU.
	if elapsed > 15*time.Second {
		t.Errorf("run took %s for a 200ms deadline, want a prompt clean finish", elapsed)
	}
	if rep.DurationSeconds <= 0 {
		t.Errorf("duration_seconds = %v, want > 0", rep.DurationSeconds)
	}
}
