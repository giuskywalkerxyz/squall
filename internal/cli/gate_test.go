package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestIsLoopbackHost(t *testing.T) {
	cases := []struct {
		host string
		want bool
	}{
		{"localhost", true},
		{"LOCALHOST", true},
		{"LocalHost", true},
		{" localhost ", true},
		{"127.0.0.1", true},
		{"127.0.0.0", true},
		{"127.255.255.254", true},
		{"127.1.2.3", true},
		{"::1", true},
		{"[::1]", true},
		{"0:0:0:0:0:0:0:1", true},
		{"", false},
		{"   ", false},
		{"localhost.", false},
		{"localhost.localdomain", false},
		{"localhost.example.com", false},
		{"example.com", false},
		{"10.0.0.1", false},
		{"192.168.1.1", false},
		{"0.0.0.0", false},
		{"128.0.0.1", false},
		{"::", false},
		{"::2", false},
		{"fe80::1", false},
		{"not a host", false},
		{"127.0.0.1.nip.io", false},
	}
	for _, tc := range cases {
		if got := IsLoopbackHost(tc.host); got != tc.want {
			t.Errorf("IsLoopbackHost(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

func TestTargetHost(t *testing.T) {
	ok := []struct {
		vector, target, want string
	}{
		{"http1", "https://127.0.0.1:8443", "127.0.0.1"},
		{"http2", "https://127.0.0.1:8443/some/path?q=1", "127.0.0.1"},
		{"http3", "http://localhost:8080/", "localhost"},
		{"mixed", "https://[::1]:8443/x", "::1"},
		{"http1", "https://example.com", "example.com"},
		{"http1", "http://user:pass@example.com:8080/x", "example.com"},
		{"syn", "127.0.0.1:8443", "127.0.0.1"},
		{"syn", "example.com:443", "example.com"},
		{"udp", "127.0.0.1:5353", "127.0.0.1"},
		{"udp", "[::1]:5353", "::1"},
	}
	for _, tc := range ok {
		got, err := TargetHost(tc.vector, tc.target)
		if err != nil {
			t.Errorf("TargetHost(%q, %q) error: %v", tc.vector, tc.target, err)
			continue
		}
		if got != tc.want {
			t.Errorf("TargetHost(%q, %q) = %q, want %q", tc.vector, tc.target, got, tc.want)
		}
	}

	bad := []struct {
		vector, target string
	}{
		{"http1", "127.0.0.1:8443"},     // no scheme
		{"http1", "https://"},           // no host
		{"http2", "://bad"},             // unparsable
		{"http3", "https://:8443"},      // empty host
		{"mixed", ""},                   // empty
		{"syn", "127.0.0.1"},            // no port
		{"syn", "127.0.0.1:not-a-port"}, // bad port
		{"syn", "127.0.0.1:70000"},      // port out of range
		{"udp", "127.0.0.1:-1"},         // negative port
		{"udp", ""},                     // empty
		{"udp", ":5353"},                // no host
	}
	for _, tc := range bad {
		if got, err := TargetHost(tc.vector, tc.target); err == nil {
			t.Errorf("TargetHost(%q, %q) = %q, want an error", tc.vector, tc.target, got)
		}
	}
}

func TestCheckAuthorized(t *testing.T) {
	const want = "target example.com is not loopback; pass --authorized to confirm you own or are authorized to test it"

	if err := CheckAuthorized("example.com", false); err == nil {
		t.Fatal("non-loopback without --authorized passed the gate")
	} else if err.Error() != want {
		t.Errorf("gate message = %q, want %q", err.Error(), want)
	}
	if err := CheckAuthorized("example.com", true); err != nil {
		t.Errorf("non-loopback with --authorized rejected: %v", err)
	}
	for _, host := range []string{"localhost", "127.0.0.1", "127.9.9.9", "::1"} {
		if err := CheckAuthorized(host, false); err != nil {
			t.Errorf("loopback host %q rejected without --authorized: %v", host, err)
		}
	}
}

func TestGateExitCodeAndMessage(t *testing.T) {
	cases := []struct {
		name string
		args []string
		host string
	}{
		{"http1 remote", []string{"http1", "--target", "http://example.com:8080", "--duration", "1s"}, "example.com"},
		{"http3 remote", []string{"http3", "--target", "https://example.com", "--duration", "1s"}, "example.com"},
		{"mixed ipv6 remote", []string{"mixed", "--target", "https://[2001:db8::1]:8443", "--duration", "1s"}, "2001:db8::1"},
		{"syn remote", []string{"syn", "--target", "192.0.2.10:443", "--duration", "1s"}, "192.0.2.10"},
		{"udp remote", []string{"udp", "--target", "192.0.2.10:53", "--duration", "1s"}, "192.0.2.10"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Main(tc.args, &stdout, &stderr)
			if code != ExitUsage {
				t.Fatalf("exit code = %d, want %d (stderr %q)", code, ExitUsage, stderr.String())
			}
			wantErr := "target " + tc.host + " is not loopback; pass --authorized to confirm you own or are authorized to test it\n"
			if stderr.String() != wantErr {
				t.Errorf("stderr = %q, want %q", stderr.String(), wantErr)
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want empty on a gate failure", stdout.String())
			}
		})
	}
}

func TestGatePassesLoopbackAndAuthorized(t *testing.T) {
	spec := &fakeSpec{metrics: true}
	registerFake("clitest-gate", spec)

	loopbackTargets := []string{
		"http://127.0.0.1:8080",
		"http://127.4.5.6:8080/x",
		"http://localhost:8080",
		"http://[::1]:8080",
	}
	for _, target := range loopbackTargets {
		var stdout, stderr bytes.Buffer
		code := Main([]string{"clitest-gate", "--target", target, "--duration", "1s", "--quiet"}, &stdout, &stderr)
		if code != ExitOK {
			t.Errorf("target %q: exit = %d, want 0 (stderr %q)", target, code, stderr.String())
			continue
		}
		if !strings.Contains(stdout.String(), "clitest-gate → "+target) {
			t.Errorf("target %q: stdout missing report header:\n%s", target, stdout.String())
		}
	}

	// A remote target passes with --authorized and reaches the vector.
	var stdout, stderr bytes.Buffer
	code := Main([]string{"clitest-gate", "--target", "http://example.com:8080", "--authorized", "--duration", "1s", "--quiet"}, &stdout, &stderr)
	if code != ExitOK {
		t.Fatalf("authorized remote target: exit = %d, want 0 (stderr %q)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "clitest-gate → http://example.com:8080") {
		t.Errorf("stdout missing report header for authorized remote target:\n%s", stdout.String())
	}
	if cfg, _, _ := spec.snapshot(); cfg.Target != "http://example.com:8080" {
		t.Errorf("vector saw target %q, want http://example.com:8080", cfg.Target)
	}
}

func TestGateInvalidTargets(t *testing.T) {
	cases := []struct {
		args     []string
		wantText string
	}{
		{[]string{"http1", "--target", "127.0.0.1:8443"}, "invalid target URL"},
		{[]string{"http2", "--target", "https://"}, "invalid target URL"},
		{[]string{"syn", "--target", "127.0.0.1"}, "expected host:port"},
		{[]string{"udp", "--target", "nonsense"}, "expected host:port"},
	}
	for _, tc := range cases {
		var stdout, stderr bytes.Buffer
		if code := Main(tc.args, &stdout, &stderr); code != ExitUsage {
			t.Errorf("%v: exit = %d, want %d", tc.args, code, ExitUsage)
		}
		if !strings.Contains(stderr.String(), tc.wantText) {
			t.Errorf("%v: stderr = %q, want it to contain %q", tc.args, stderr.String(), tc.wantText)
		}
	}
}
