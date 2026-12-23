package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/giuskywalkerxyz/squall/internal/attack"
	"github.com/giuskywalkerxyz/squall/internal/engine"
	"github.com/giuskywalkerxyz/squall/internal/version"
)

// attackFunc adapts a function to attack.Attacker for test vectors.
type attackFunc func(ctx context.Context, cfg attack.Config, col *engine.Collector, lim *engine.Limiter) error

// Run implements attack.Attacker.
func (f attackFunc) Run(ctx context.Context, cfg attack.Config, col *engine.Collector, lim *engine.Limiter) error {
	return f(ctx, cfg, col, lim)
}

// fakeSpec describes the behaviour of a registered test vector.
type fakeSpec struct {
	mu      sync.Mutex
	cfg     attack.Config
	lim     *engine.Limiter
	calls   int
	retErr  error
	wait    bool
	metrics bool
}

func (s *fakeSpec) run(ctx context.Context, cfg attack.Config, col *engine.Collector, lim *engine.Limiter) error {
	s.mu.Lock()
	s.cfg, s.lim = cfg, lim
	s.calls++
	s.mu.Unlock()
	if s.metrics {
		col.AddSent(3, 30)
		col.AddResponse(200, 2*time.Millisecond, 9)
		col.AddResponse(404, 4*time.Millisecond, 9)
		col.AddError()
	}
	if s.wait {
		<-ctx.Done()
		return ctx.Err()
	}
	return s.retErr
}

func (s *fakeSpec) snapshot() (attack.Config, *engine.Limiter, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg, s.lim, s.calls
}

var (
	fakeMu    sync.Mutex
	fakeSpecs = map[string]*fakeSpec{}
	fakeOnce  sync.Map // vector name -> struct{}
)

// registerFake registers a test vector under name once per test binary and
// points it at spec. Re-registering the same name (go test -count=N) only
// swaps the spec, so the registry never sees a duplicate.
func registerFake(name string, spec *fakeSpec) {
	fakeMu.Lock()
	fakeSpecs[name] = spec
	fakeMu.Unlock()
	if _, loaded := fakeOnce.LoadOrStore(name, struct{}{}); loaded {
		return
	}
	attack.Register(name, func() attack.Attacker {
		return attackFunc(func(ctx context.Context, cfg attack.Config, col *engine.Collector, lim *engine.Limiter) error {
			fakeMu.Lock()
			s := fakeSpecs[name]
			fakeMu.Unlock()
			return s.run(ctx, cfg, col, lim)
		})
	})
}

func defaultUserAgent() string { return version.Name + "/" + version.Version }

func TestRunFlagDefaults(t *testing.T) {
	httpDefaults := attack.Config{
		Target:    "https://127.0.0.1:8443",
		Duration:  10 * time.Second,
		Timeout:   5 * time.Second,
		Rate:      0,
		Workers:   50,
		Method:    "GET",
		Path:      "/",
		UserAgent: defaultUserAgent(),
	}
	cases := []struct {
		vector string
		want   attack.Config
	}{
		{"http1", httpDefaults},
		{"http2", httpDefaults},
		{"http3", func() attack.Config { c := httpDefaults; c.ZeroRTT = true; return c }()},
		{"mixed", httpDefaults},
		{"syn", attack.Config{Target: "127.0.0.1:8443", Duration: 10 * time.Second, Timeout: 5 * time.Second, Workers: 4, Spoof: true}},
		{"udp", attack.Config{Target: "127.0.0.1:5353", Duration: 10 * time.Second, Timeout: 5 * time.Second, Workers: 4, Preset: "raw", PayloadSize: 512}},
	}
	for _, tc := range cases {
		t.Run(tc.vector, func(t *testing.T) {
			fs, rf := newRunFlagSet(tc.vector)
			if err := fs.Parse(nil); err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if !reflect.DeepEqual(rf.cfg, tc.want) {
				t.Errorf("defaults for %s:\n got  %+v\n want %+v", tc.vector, rf.cfg, tc.want)
			}
			if rf.authorized || rf.quiet || rf.jsonStdout || rf.jsonFile != "" {
				t.Errorf("CLI-only defaults for %s = %+v, want all zero", tc.vector, rf)
			}
		})
	}
}

func TestVectorFlagPresence(t *testing.T) {
	httpFlags := []string{"insecure", "method", "path", "body-size", "header", "cache-bust", "user-agent"}
	common := []string{"target", "duration", "timeout", "rate", "workers", "authorized", "quiet", "json", "json-out"}
	all := append([]string{}, common...)
	all = append(all, httpFlags...)
	all = append(all, "rapid-reset", "zero-rtt", "spoof", "source-ip", "preset", "payload-size")

	cases := []struct {
		vector string
		want   []string
	}{
		{"http1", append(append([]string{}, common...), httpFlags...)},
		{"http2", append(append(append([]string{}, common...), httpFlags...), "rapid-reset")},
		{"http3", append(append(append([]string{}, common...), httpFlags...), "zero-rtt")},
		{"mixed", append(append([]string{}, common...), httpFlags...)},
		{"syn", append(append([]string{}, common...), "spoof", "source-ip")},
		{"udp", append(append([]string{}, common...), "preset", "payload-size")},
	}
	for _, tc := range cases {
		fs, _ := newRunFlagSet(tc.vector)
		present := map[string]bool{}
		fs.VisitAll(func(f *flag.Flag) { present[f.Name] = true })
		for _, name := range tc.want {
			if !present[name] {
				t.Errorf("%s: flag --%s missing", tc.vector, name)
			}
		}
		for _, name := range all {
			wantPresent := false
			for _, w := range tc.want {
				if w == name {
					wantPresent = true
				}
			}
			if !wantPresent && present[name] {
				t.Errorf("%s: unexpected flag --%s", tc.vector, name)
			}
		}
	}
}

func TestRunFlagMappingHTTP(t *testing.T) {
	want := attack.Config{
		Target:     "https://127.0.0.1:9443/submit",
		Duration:   3 * time.Second,
		Timeout:    750 * time.Millisecond,
		Rate:       120,
		Workers:    8,
		Insecure:   true,
		Method:     "POST",
		Path:       "/submit",
		BodySize:   64,
		Headers:    []string{"X-One: 1", "X-Two: two"},
		CacheBust:  true,
		UserAgent:  "custom-agent/1.0",
		RapidReset: true,
	}
	for _, vector := range []string{"http1", "http2", "http3", "mixed"} {
		t.Run(vector, func(t *testing.T) {
			args := []string{
				"--target", want.Target,
				"--duration", "3s",
				"--timeout", "750ms",
				"--rate", "120",
				"--workers", "8",
				"--insecure",
				"--method", "POST",
				"--path", "/submit",
				"--body-size", "64",
				"--header", "X-One: 1",
				"--header", "X-Two: two",
				"--cache-bust",
				"--user-agent", "custom-agent/1.0",
				"--authorized",
				"--quiet",
				"--json",
				"--json-out", "/tmp/report.json",
			}
			wantCfg := want
			switch vector {
			case "http2":
				args = append(args, "--rapid-reset")
			case "http3":
				args = append(args, "--zero-rtt=false")
				wantCfg.RapidReset = false
			default:
				wantCfg.RapidReset = false
			}
			fs, rf := newRunFlagSet(vector)
			if err := fs.Parse(args); err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if !reflect.DeepEqual(rf.cfg, wantCfg) {
				t.Errorf("cfg:\n got  %+v\n want %+v", rf.cfg, wantCfg)
			}
			if !rf.authorized || !rf.quiet || !rf.jsonStdout || rf.jsonFile != "/tmp/report.json" {
				t.Errorf("CLI-only flags = %+v", rf)
			}
		})
	}
}

func TestRunFlagMappingSynUDP(t *testing.T) {
	t.Run("syn", func(t *testing.T) {
		fs, rf := newRunFlagSet("syn")
		if err := fs.Parse([]string{"--target", "192.0.2.1:443", "--duration", "2s", "--timeout", "1s", "--rate", "10", "--workers", "2", "--spoof=false", "--source-ip", "10.0.0.5", "--authorized", "--quiet"}); err != nil {
			t.Fatalf("Parse: %v", err)
		}
		want := attack.Config{
			Target:   "192.0.2.1:443",
			Duration: 2 * time.Second,
			Timeout:  time.Second,
			Rate:     10,
			Workers:  2,
			Spoof:    false,
			SourceIP: "10.0.0.5",
		}
		if !reflect.DeepEqual(rf.cfg, want) {
			t.Errorf("syn cfg:\n got  %+v\n want %+v", rf.cfg, want)
		}
		if !rf.authorized || !rf.quiet {
			t.Errorf("syn CLI flags = %+v, want authorized and quiet", rf)
		}
	})

	t.Run("udp", func(t *testing.T) {
		fs, rf := newRunFlagSet("udp")
		if err := fs.Parse([]string{"--target", "127.0.0.1:15353", "--preset", "dns", "--payload-size", "64", "--rate", "500", "--workers", "6"}); err != nil {
			t.Fatalf("Parse: %v", err)
		}
		want := attack.Config{
			Target:      "127.0.0.1:15353",
			Duration:    10 * time.Second,
			Timeout:     5 * time.Second,
			Rate:        500,
			Workers:     6,
			Preset:      "dns",
			PayloadSize: 64,
		}
		if !reflect.DeepEqual(rf.cfg, want) {
			t.Errorf("udp cfg:\n got  %+v\n want %+v", rf.cfg, want)
		}
	})
}

func TestRunFlowHumanReport(t *testing.T) {
	spec := &fakeSpec{metrics: true, wait: true}
	registerFake("clitest-run", spec)

	var stdout, stderr bytes.Buffer
	code := Main([]string{
		"clitest-run",
		"--target", "http://127.0.0.1:9/x",
		"--duration", "40ms",
		"--workers", "7",
		"--rate", "25",
		"--quiet",
	}, &stdout, &stderr)
	if code != ExitOK {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Errorf("--quiet run wrote to stderr: %q", stderr.String())
	}

	out := stdout.String()
	for _, want := range []string{
		"squall 0.1.0 — clitest-run → http://127.0.0.1:9/x",
		"3 requests",
		"req/s",
		"2xx=1  4xx=1",
		"latency (ms)",
		"p50=", "p90=", "p95=", "p99=", "max=",
		"success rate    66.67%",
		"bytes sent      30 B",
		"bytes received  18 B",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "amplification") || strings.Contains(out, "syn_spoof") {
		t.Errorf("HTTP-style report has vector-specific rows:\n%s", out)
	}

	cfg, lim, calls := spec.snapshot()
	if calls != 1 {
		t.Errorf("vector called %d times, want 1", calls)
	}
	if cfg.Target != "http://127.0.0.1:9/x" || cfg.Duration != 40*time.Millisecond || cfg.Workers != 7 || cfg.Rate != 25 {
		t.Errorf("vector received cfg %+v, want target/duration/workers/rate from flags", cfg)
	}
	if cfg.Timeout != 5*time.Second || cfg.Method != "GET" || cfg.Path != "/" || cfg.UserAgent != defaultUserAgent() {
		t.Errorf("vector received unexpected defaults: %+v", cfg)
	}
	if lim == nil || lim.Limit() != 25 {
		t.Errorf("limiter = %v, want limit 25", lim)
	}
}

func TestRunFlowUnlimitedRate(t *testing.T) {
	spec := &fakeSpec{wait: true}
	registerFake("clitest-unlimited", spec)

	var stdout, stderr bytes.Buffer
	code := Main([]string{"clitest-unlimited", "--target", "http://127.0.0.1:9", "--duration", "20ms", "--quiet"}, &stdout, &stderr)
	if code != ExitOK {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, stderr.String())
	}
	if _, lim, _ := spec.snapshot(); lim != nil {
		t.Errorf("limiter = %v, want nil for --rate 0 (unlimited)", lim)
	}
}

func TestRunFlowJSONStdoutAndFile(t *testing.T) {
	spec := &fakeSpec{metrics: true, wait: true}
	registerFake("clitest-json", spec)

	path := filepath.Join(t.TempDir(), "report.json")
	var stdout, stderr bytes.Buffer
	code := Main([]string{
		"clitest-json",
		"--target", "http://127.0.0.1:9",
		"--duration", "30ms",
		"--json",
		"--json-out", path,
		"--quiet",
	}, &stdout, &stderr)
	if code != ExitOK {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Errorf("--quiet run wrote to stderr: %q", stderr.String())
	}

	var rep Report
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("stdout is not a JSON report: %v\n%s", err, stdout.String())
	}
	if rep.Tool != "squall" || rep.Version != version.Version || rep.Vector != "clitest-json" || rep.Target != "http://127.0.0.1:9" {
		t.Errorf("report identity = %+v", rep)
	}
	if rep.Sent != 3 || rep.Responses != 2 || rep.Errors != 1 || rep.BytesSent != 30 || rep.BytesReceived != 18 {
		t.Errorf("report counters = %+v, want sent=3 responses=2 errors=1 bytes 30/18", rep)
	}
	if rep.StatusClass["2xx"] != 1 || rep.StatusClass["4xx"] != 1 || len(rep.StatusClass) != 2 {
		t.Errorf("status_class = %v, want 2xx=1 4xx=1", rep.StatusClass)
	}
	if rep.Amplification != nil || rep.SynSpoof != nil {
		t.Errorf("vector-specific pointers set on a non-udp/syn run: %+v", rep)
	}
	if rep.DurationSeconds <= 0 || rep.RequestsPerSecond <= 0 {
		t.Errorf("duration_seconds = %v, requests_per_second = %v, want > 0", rep.DurationSeconds, rep.RequestsPerSecond)
	}
	if rep.LatencyMs.Max <= 0 || rep.LatencyMs.P50 <= 0 {
		t.Errorf("latency_ms = %+v, want positive samples", rep.LatencyMs)
	}
	if _, err := time.Parse(time.RFC3339, rep.StartedAt); err != nil {
		t.Errorf("started_at %q is not RFC3339: %v", rep.StartedAt, err)
	}

	fileData, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read --json-out: %v", err)
	}
	if !bytes.Equal(fileData, stdout.Bytes()) {
		t.Error("--json-out file differs from the JSON printed to stdout")
	}
}

func TestRunFlowJSONOutFailure(t *testing.T) {
	spec := &fakeSpec{metrics: true, wait: true}
	registerFake("clitest-jsonfail", spec)

	bad := filepath.Join(t.TempDir(), "missing-dir", "report.json")
	var stdout, stderr bytes.Buffer
	code := Main([]string{
		"clitest-jsonfail",
		"--target", "http://127.0.0.1:9",
		"--duration", "20ms",
		"--json-out", bad,
		"--quiet",
	}, &stdout, &stderr)
	if code != ExitError {
		t.Fatalf("exit = %d, want %d (stderr %q)", code, ExitError, stderr.String())
	}
	if !strings.Contains(stdout.String(), "clitest-jsonfail → http://127.0.0.1:9") {
		t.Errorf("report was not printed to stdout despite --json-out failure:\n%s", stdout.String())
	}
	if !strings.Contains(stderr.String(), "write --json-out") {
		t.Errorf("stderr = %q, want a --json-out error", stderr.String())
	}
}

func TestRunFlowCleanFinish(t *testing.T) {
	cases := []struct {
		name string
		err  error
	}{
		{"nil", nil},
		{"deadline", context.DeadlineExceeded},
		{"canceled", context.Canceled},
		{"wrapped deadline", fmt.Errorf("request loop: %w", context.DeadlineExceeded)},
		{"wrapped canceled", fmt.Errorf("request loop: %w", context.Canceled)},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			name := fmt.Sprintf("clitest-clean-%d", i)
			registerFake(name, &fakeSpec{metrics: true, retErr: tc.err})
			var stdout, stderr bytes.Buffer
			code := Main([]string{name, "--target", "http://127.0.0.1:9", "--duration", "1s", "--quiet"}, &stdout, &stderr)
			if code != ExitOK {
				t.Fatalf("exit = %d, want 0 (stderr %q)", code, stderr.String())
			}
			if stderr.Len() != 0 {
				t.Errorf("clean finish wrote to stderr: %q", stderr.String())
			}
			if !strings.Contains(stdout.String(), "clitest-clean-") {
				t.Errorf("report missing from stdout:\n%s", stdout.String())
			}
		})
	}
}

func TestRunFlowFatalError(t *testing.T) {
	registerFake("clitest-fatal", &fakeSpec{metrics: true, retErr: errors.New("boom")})

	var stdout, stderr bytes.Buffer
	code := Main([]string{"clitest-fatal", "--target", "http://127.0.0.1:9", "--duration", "1s", "--quiet"}, &stdout, &stderr)
	if code != ExitError {
		t.Fatalf("exit = %d, want %d", code, ExitError)
	}
	if !strings.Contains(stdout.String(), "clitest-fatal → http://127.0.0.1:9") || !strings.Contains(stdout.String(), "3 requests") {
		t.Errorf("report was not printed before the fatal error:\n%s", stdout.String())
	}
	if got, want := stderr.String(), "squall clitest-fatal: boom\n"; got != want {
		t.Errorf("stderr = %q, want %q", got, want)
	}
}

func TestRunFlowBannerAndLiveLine(t *testing.T) {
	registerFake("clitest-live", &fakeSpec{metrics: true, wait: true})

	var stdout, stderr bytes.Buffer
	code := Main([]string{
		"clitest-live",
		"--target", "http://127.0.0.1:9",
		"--duration", "1100ms",
	}, &stdout, &stderr)
	if code != ExitOK {
		t.Fatalf("exit = %d, want 0 (stderr %q)", code, stderr.String())
	}
	errOut := stderr.String()
	if !strings.Contains(errOut, "squall 0.1.0 — clitest-live → http://127.0.0.1:9 (workers=50, rate=unlimited, duration=1.1s, timeout=5s)") {
		t.Errorf("stderr missing the start banner:\n%s", errOut)
	}
	if !strings.Contains(errOut, "[  1s] sent=3 (") || !strings.Contains(errOut, "recv=2 errors=1") ||
		!strings.Contains(errOut, "2xx=1 4xx=1") {
		t.Errorf("stderr missing the live status line:\n%s", errOut)
	}
	if !strings.Contains(stdout.String(), "clitest-live → http://127.0.0.1:9") {
		t.Errorf("stdout missing the final report:\n%s", stdout.String())
	}
}

func TestRunUnknownVectorExit1(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := cmdRun("nosuchvector", []string{"--quiet"}, &stdout, &stderr)
	if code != ExitError {
		t.Fatalf("exit = %d, want %d", code, ExitError)
	}
	if !strings.Contains(stderr.String(), `unknown vector "nosuchvector"`) {
		t.Errorf("stderr = %q, want unknown vector error", stderr.String())
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout = %q, want empty when the vector cannot be created", stdout.String())
	}
}

func TestValidateRunConfig(t *testing.T) {
	valid := attack.Config{Target: "http://127.0.0.1:8080", Duration: time.Second, Timeout: time.Second, Workers: 1}
	if err := validateRunConfig(&valid); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	bad := []struct {
		name   string
		mutate func(*attack.Config)
		want   string
	}{
		{"empty target", func(c *attack.Config) { c.Target = "  " }, "--target"},
		{"zero duration", func(c *attack.Config) { c.Duration = 0 }, "--duration"},
		{"negative duration", func(c *attack.Config) { c.Duration = -time.Second }, "--duration"},
		{"zero timeout", func(c *attack.Config) { c.Timeout = 0 }, "--timeout"},
		{"negative rate", func(c *attack.Config) { c.Rate = -1 }, "--rate"},
		{"zero workers", func(c *attack.Config) { c.Workers = 0 }, "--workers"},
		{"negative body size", func(c *attack.Config) { c.BodySize = -1 }, "--body-size"},
		{"negative payload size", func(c *attack.Config) { c.PayloadSize = -1 }, "--payload-size"},
	}
	for _, tc := range bad {
		c := valid
		tc.mutate(&c)
		err := validateRunConfig(&c)
		if err == nil {
			t.Errorf("%s: accepted", tc.name)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %q does not mention %s", tc.name, err, tc.want)
		}
	}
}

func TestRunUsageErrorsExit2(t *testing.T) {
	cases := []struct {
		name     string
		args     []string
		wantText string
	}{
		{"unknown flag", []string{"http1", "--bogus"}, "flag provided but not defined: -bogus"},
		{"unknown bool value", []string{"http1", "--insecure=maybe"}, "invalid boolean value"},
		{"bad duration", []string{"http1", "--duration", "soon"}, `invalid value "soon" for flag -duration`},
		{"bad int", []string{"http1", "--workers", "many"}, `invalid value "many" for flag -workers`},
		{"unexpected arg", []string{"http1", "extra"}, `unexpected argument "extra"`},
		{"zero duration", []string{"http1", "--duration", "0s"}, "--duration must be greater than 0"},
		{"negative timeout", []string{"http1", "--timeout", "-1s"}, "--timeout must be greater than 0"},
		{"negative rate", []string{"http1", "--rate", "-5"}, "--rate must be 0 (unlimited) or greater"},
		{"zero workers", []string{"http1", "--workers", "0"}, "--workers must be at least 1"},
		{"negative body size", []string{"http1", "--body-size", "-1"}, "--body-size must not be negative"},
		{"negative payload size", []string{"udp", "--payload-size", "-1"}, "--payload-size must not be negative"},
		{"empty target", []string{"http1", "--target", ""}, "--target must not be empty"},
		{"lab unknown flag", []string{"lab", "--bogus"}, "flag provided but not defined: -bogus"},
		{"lab unexpected arg", []string{"lab", "extra"}, `unexpected argument "extra"`},
		{"version extra", []string{"version", "extra"}, `unexpected argument "extra"`},
		{"vectors extra", []string{"vectors", "extra"}, `unexpected argument "extra"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Main(tc.args, &stdout, &stderr)
			if code != ExitUsage {
				t.Errorf("exit = %d, want %d (stdout %q, stderr %q)", code, ExitUsage, stdout.String(), stderr.String())
			}
			if !strings.Contains(stderr.String(), tc.wantText) {
				t.Errorf("stderr = %q, want it to contain %q", stderr.String(), tc.wantText)
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want empty on a usage error", stdout.String())
			}
		})
	}
}

func TestHelpVersionVectors(t *testing.T) {
	t.Run("top-level help", func(t *testing.T) {
		for _, args := range [][]string{nil, {"help"}, {"-h"}, {"--help"}, {"-help"}, {"help", "version"}, {"help", "bogus"}} {
			var stdout, stderr bytes.Buffer
			code := Main(args, &stdout, &stderr)
			if code != ExitOK {
				t.Errorf("%v: exit = %d, want 0", args, code)
			}
			out := stdout.String()
			for _, want := range []string{
				"squall " + version.Version + " — modern authorized-use multi-vector DoS stress tester",
				"USAGE", "squall lab [flags]", "squall vectors", "squall version",
				"--target", "--duration", "--timeout", "--rate", "--workers", "--authorized",
				"--quiet", "--json", "--json-out",
				"--rapid-reset", "--zero-rtt", "--spoof", "--source-ip", "--preset", "--payload-size",
				"--http1-addr", "--tls-addr", "--udp-addr", "--cert-out",
				"127.0.0.1:8443", "127.0.0.1:5353",
				"EXIT CODES",
			} {
				if !strings.Contains(out, want) {
					t.Errorf("%v: help missing %q", args, want)
				}
			}
			if stderr.Len() != 0 {
				t.Errorf("%v: help wrote to stderr: %q", args, stderr.String())
			}
		}
	})

	t.Run("version", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if code := Main([]string{"version"}, &stdout, &stderr); code != ExitOK {
			t.Fatalf("exit = %d, want 0", code)
		}
		if got, want := stdout.String(), "squall "+version.Version+"\n"; got != want {
			t.Errorf("stdout = %q, want %q", got, want)
		}
		if stderr.Len() != 0 {
			t.Errorf("stderr = %q, want empty", stderr.String())
		}
	})

	t.Run("per-vector help", func(t *testing.T) {
		cases := []struct {
			args     []string
			want     []string
			unwanted []string
		}{
			{[]string{"http1", "--help"}, []string{"Usage: squall http1 [flags]", "--insecure", "--method", "--path", "--body-size", "--header", "--cache-bust", "--user-agent", "--authorized", "--json-out"}, []string{"--rapid-reset", "--zero-rtt", "--spoof", "--preset"}},
			{[]string{"http1", "-h"}, []string{"Usage: squall http1 [flags]"}, []string{"--rapid-reset"}},
			{[]string{"http2", "--help"}, []string{"Usage: squall http2 [flags]", "--rapid-reset", "--insecure"}, []string{"--zero-rtt", "--spoof", "--preset"}},
			{[]string{"http3", "--help"}, []string{"Usage: squall http3 [flags]", "--zero-rtt", "(default true)", "--insecure"}, []string{"--rapid-reset", "--spoof", "--preset"}},
			{[]string{"help", "http3"}, []string{"Usage: squall http3 [flags]", "--zero-rtt"}, []string{"--rapid-reset"}},
			{[]string{"mixed", "--help"}, []string{"Usage: squall mixed [flags]", "--insecure", "--cache-bust"}, []string{"--rapid-reset", "--zero-rtt"}},
			{[]string{"syn", "--help"}, []string{"Usage: squall syn [flags]", "--spoof", "(default true)", "--source-ip", "--target URL", "or host:port (syn, udp)", "(default 127.0.0.1:8443)"}, []string{"--insecure", "--preset", "--rapid-reset"}},
			{[]string{"udp", "--help"}, []string{"Usage: squall udp [flags]", "--preset PRESET", "(default raw)", "--payload-size SIZE", "(default 512)", "(default 127.0.0.1:5353)"}, []string{"--insecure", "--spoof", "--rapid-reset"}},
			{[]string{"lab", "--help"}, []string{"Usage: squall lab [flags]", "--http1-addr", "127.0.0.1:8080", "--tls-addr", "127.0.0.1:8443", "--udp-addr", "127.0.0.1:5353", "--cert-out", "--quiet"}, []string{"--target", "--authorized"}},
			{[]string{"help", "lab"}, []string{"Usage: squall lab [flags]", "--tls-addr"}, []string{"--target"}},
		}
		for _, tc := range cases {
			var stdout, stderr bytes.Buffer
			code := Main(tc.args, &stdout, &stderr)
			if code != ExitOK {
				t.Errorf("%v: exit = %d, want 0 (stderr %q)", tc.args, code, stderr.String())
			}
			for _, want := range tc.want {
				if !strings.Contains(stdout.String(), want) {
					t.Errorf("%v: help missing %q:\n%s", tc.args, want, stdout.String())
				}
			}
			for _, unwanted := range tc.unwanted {
				if strings.Contains(stdout.String(), unwanted) {
					t.Errorf("%v: help unexpectedly contains %q:\n%s", tc.args, unwanted, stdout.String())
				}
			}
			if stderr.Len() != 0 {
				t.Errorf("%v: help wrote to stderr: %q", tc.args, stderr.String())
			}
		}
	})
}

func TestUnknownCommands(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"bogus"}, `squall: unknown command "bogus"`},
		{[]string{"--bogus"}, `squall: unknown flag "--bogus"`},
		{[]string{"-v"}, `squall: unknown flag "-v"`},
		{[]string{"HTTP1"}, `squall: unknown command "HTTP1"`},
	}
	for _, tc := range cases {
		var stdout, stderr bytes.Buffer
		if code := Main(tc.args, &stdout, &stderr); code != ExitUsage {
			t.Errorf("%v: exit = %d, want %d", tc.args, code, ExitUsage)
		}
		if !strings.Contains(stderr.String(), tc.want) {
			t.Errorf("%v: stderr = %q, want it to contain %q", tc.args, stderr.String(), tc.want)
		}
		if stdout.Len() != 0 {
			t.Errorf("%v: stdout = %q, want empty", tc.args, stdout.String())
		}
	}
}

func TestVectorsCommand(t *testing.T) {
	registerFake("clitest-vec", &fakeSpec{})

	var stdout, stderr bytes.Buffer
	if code := Main([]string{"vectors"}, &stdout, &stderr); code != ExitOK {
		t.Fatalf("exit = %d, want 0", code)
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want empty", stderr.String())
	}
	out := stdout.String()
	names := attack.Names()
	if len(names) == 0 {
		t.Fatal("attack.Names() is empty; the built-in vectors should be registered")
	}
	for _, name := range names {
		if !strings.Contains(out, name) {
			t.Errorf("vectors output missing registered vector %q:\n%s", name, out)
		}
	}
	if !strings.Contains(out, "clitest-vec") || !strings.Contains(out, "custom vector") {
		t.Errorf("vectors output missing custom registered vector:\n%s", out)
	}
	for name, desc := range vectorDescriptions {
		registered := false
		for _, n := range names {
			if n == name {
				registered = true
			}
		}
		if registered && !strings.Contains(out, desc) {
			t.Errorf("vectors output missing description for %q:\n%s", name, out)
		}
	}
	if strings.Contains(out, "\t") {
		t.Errorf("vectors output contains tabs:\n%q", out)
	}
}
