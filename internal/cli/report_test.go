package cli

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/giuskywalkerxyz/squall/internal/attack"
	"github.com/giuskywalkerxyz/squall/internal/engine"
	"github.com/giuskywalkerxyz/squall/internal/version"
)

// sampleSnapshot builds a deterministic snapshot: 10 units sent carrying
// 1000 bytes, three responses (two 200, one 503) with 50 bytes each, one
// error.
func sampleSnapshot() engine.Snapshot {
	col := engine.NewCollector()
	col.AddSent(10, 1000)
	col.AddResponse(200, 2*time.Millisecond, 50)
	col.AddResponse(200, 4*time.Millisecond, 50)
	col.AddResponse(503, 6*time.Millisecond, 50)
	col.AddError()
	return col.Snapshot()
}

func decodeJSONMap(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("report is not valid JSON: %v\n%s", err, data)
	}
	return m
}

func keysOf(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func assertKeys(t *testing.T, what string, m map[string]any, want ...string) {
	t.Helper()
	if len(m) != len(want) {
		t.Errorf("%s has keys %v, want exactly %v", what, keysOf(m), want)
	}
	for _, k := range want {
		if _, ok := m[k]; !ok {
			t.Errorf("%s is missing key %q (has %v)", what, k, keysOf(m))
		}
	}
}

func approx(t *testing.T, name string, got, want float64) {
	t.Helper()
	if math.Abs(got-want) > 1e-9*math.Max(1, math.Abs(want)) {
		t.Errorf("%s = %v, want %v", name, got, want)
	}
}

func TestReportJSONShapeHTTP(t *testing.T) {
	started := time.Date(2026, 12, 23, 15, 0, 0, 0, time.UTC)
	cfg := attack.Config{Target: "https://127.0.0.1:8443", Spoof: true}
	rep := NewReport("http3", cfg, sampleSnapshot(), started, 2*time.Second)

	data, err := rep.JSON()
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	if !bytes.HasSuffix(data, []byte("\n")) {
		t.Error("JSON output is not newline-terminated")
	}

	m := decodeJSONMap(t, data)
	assertKeys(t, "report", m,
		"tool", "version", "vector", "target", "started_at", "duration_seconds",
		"sent", "responses", "errors", "bytes_sent", "bytes_received",
		"requests_per_second", "send_mbps", "recv_mbps", "success_rate",
		"latency_ms", "status_class")

	if m["tool"] != "squall" || version.Name != "squall" {
		t.Errorf("tool = %v (version.Name = %q), want \"squall\"", m["tool"], version.Name)
	}
	if m["version"] != version.Version {
		t.Errorf("version = %v, want %q", m["version"], version.Version)
	}
	if m["vector"] != "http3" || m["target"] != "https://127.0.0.1:8443" {
		t.Errorf("vector/target = %v/%v", m["vector"], m["target"])
	}
	if m["started_at"] != "2026-12-23T15:00:00Z" {
		t.Errorf("started_at = %v, want RFC3339 UTC 2026-12-23T15:00:00Z", m["started_at"])
	}
	if _, err := time.Parse(time.RFC3339, m["started_at"].(string)); err != nil {
		t.Errorf("started_at is not RFC3339: %v", err)
	}

	// Counters pass through from the snapshot unchanged.
	for key, want := range map[string]float64{
		"duration_seconds": 2,
		"sent":             10,
		"responses":        3,
		"errors":           1,
		"bytes_sent":       1000,
		"bytes_received":   150,
	} {
		if got := m[key].(float64); got != want {
			t.Errorf("%s = %v, want %v", key, got, want)
		}
	}

	// Derived rates.
	approx(t, "requests_per_second", m["requests_per_second"].(float64), 5) // 10 / 2s
	approx(t, "send_mbps", m["send_mbps"].(float64), 1000*8/2/1e6)          // bytes*8/elapsed/1e6
	approx(t, "recv_mbps", m["recv_mbps"].(float64), 150*8/2/1e6)           // bytes*8/elapsed/1e6
	approx(t, "success_rate", m["success_rate"].(float64), 0.3)             // responses / sent
	latency := m["latency_ms"].(map[string]any)
	assertKeys(t, "latency_ms", latency, "p50", "p90", "p95", "p99", "max")
	for _, k := range []string{"p50", "p90", "p95", "p99", "max"} {
		if latency[k].(float64) <= 0 {
			t.Errorf("latency_ms.%s = %v, want > 0 for a snapshot with samples", k, latency[k])
		}
	}
	if latency["max"].(float64) < latency["p50"].(float64) {
		t.Errorf("latency max %v < p50 %v", latency["max"], latency["p50"])
	}

	// Only non-zero status classes are present.
	classes := m["status_class"].(map[string]any)
	assertKeys(t, "status_class", classes, "2xx", "5xx")
	if classes["2xx"].(float64) != 2 || classes["5xx"].(float64) != 1 {
		t.Errorf("status_class = %v, want 2xx=2 5xx=1", classes)
	}

	// Vector-specific keys stay absent for HTTP vectors.
	if _, ok := m["amplification"]; ok {
		t.Error("http3 report unexpectedly has amplification")
	}
	if _, ok := m["syn_spoof"]; ok {
		t.Error("http3 report unexpectedly has syn_spoof")
	}
}

func TestReportVectorSpecificKeys(t *testing.T) {
	started := time.Date(2026, 12, 23, 15, 0, 0, 0, time.UTC)

	t.Run("udp amplification", func(t *testing.T) {
		col := engine.NewCollector()
		col.AddSent(4, 400)
		col.AddResponse(0, 0, 800) // bytes_received / bytes_sent = 2.0
		rep := NewReport("udp", attack.Config{Target: "127.0.0.1:5353"}, col.Snapshot(), started, time.Second)
		m := decodeJSONMap(t, mustJSON(t, rep))
		amp, ok := m["amplification"]
		if !ok {
			t.Fatalf("udp report missing amplification: %v", keysOf(m))
		}
		approx(t, "amplification", amp.(float64), 2.0)
		if _, ok := m["syn_spoof"]; ok {
			t.Error("udp report unexpectedly has syn_spoof")
		}
		if got := m["status_class"].(map[string]any); len(got) != 0 {
			t.Errorf("udp status_class = %v, want empty object", got)
		}
		if got := m["latency_ms"].(map[string]any); got["max"].(float64) != 0 {
			t.Errorf("udp latency max = %v, want 0 (no samples)", got["max"])
		}
	})

	t.Run("udp amplification without traffic", func(t *testing.T) {
		rep := NewReport("udp", attack.Config{Target: "127.0.0.1:5353"}, engine.Snapshot{}, started, time.Second)
		m := decodeJSONMap(t, mustJSON(t, rep))
		amp, ok := m["amplification"]
		if !ok {
			t.Fatalf("udp report missing amplification for an empty run: %v", keysOf(m))
		}
		if amp.(float64) != 0 {
			t.Errorf("amplification with bytes_sent=0 = %v, want 0", amp)
		}
	})

	t.Run("syn spoof true", func(t *testing.T) {
		rep := NewReport("syn", attack.Config{Target: "127.0.0.1:8443", Spoof: true}, engine.Snapshot{}, started, time.Second)
		m := decodeJSONMap(t, mustJSON(t, rep))
		spoof, ok := m["syn_spoof"]
		if !ok {
			t.Fatalf("syn report missing syn_spoof: %v", keysOf(m))
		}
		if spoof != true {
			t.Errorf("syn_spoof = %v, want true", spoof)
		}
		if _, ok := m["amplification"]; ok {
			t.Error("syn report unexpectedly has amplification")
		}
	})

	t.Run("syn spoof false", func(t *testing.T) {
		rep := NewReport("syn", attack.Config{Target: "127.0.0.1:8443", Spoof: false}, engine.Snapshot{}, started, time.Second)
		m := decodeJSONMap(t, mustJSON(t, rep))
		spoof, ok := m["syn_spoof"]
		if !ok {
			t.Fatalf("syn report missing syn_spoof when false: %v", keysOf(m))
		}
		if spoof != false {
			t.Errorf("syn_spoof = %v, want false", spoof)
		}
	})
}

func TestReportDerivedValueEdgeCases(t *testing.T) {
	started := time.Date(2026, 12, 23, 15, 0, 0, 0, time.UTC)

	// Nothing sent: all rates are zero, never NaN or Inf.
	rep := NewReport("http1", attack.Config{Target: "http://127.0.0.1:8080"}, engine.Snapshot{}, started, time.Second)
	if rep.RequestsPerSecond != 0 || rep.SendMbps != 0 || rep.RecvMbps != 0 || rep.SuccessRate != 0 {
		t.Errorf("empty run rates = %+v, want all zero", rep)
	}

	// Zero elapsed time must not divide by zero.
	rep = NewReport("http1", attack.Config{Target: "http://127.0.0.1:8080"}, sampleSnapshot(), started, 0)
	if rep.DurationSeconds != 0 || rep.RequestsPerSecond != 0 || rep.SendMbps != 0 || rep.RecvMbps != 0 {
		t.Errorf("zero-elapsed rates = %+v, want zero rates", rep)
	}
	if rep.SuccessRate != 0.3 {
		t.Errorf("success rate with zero elapsed = %v, want 0.3 (not time dependent)", rep.SuccessRate)
	}

	// Responses above sent (e.g. multi-packet UDP replies) clamp to 1.
	col := engine.NewCollector()
	col.AddSent(4, 100)
	col.AddResponse(0, 0, 10)
	col.AddResponse(0, 0, 10)
	col.AddResponse(0, 0, 10)
	col.AddResponse(0, 0, 10)
	col.AddResponse(0, 0, 10)
	rep = NewReport("udp", attack.Config{Target: "127.0.0.1:5353"}, col.Snapshot(), started, time.Second)
	if rep.SuccessRate != 1 {
		t.Errorf("success rate with responses > sent = %v, want 1", rep.SuccessRate)
	}
	approx(t, "amplification", *rep.Amplification, 0.5)

	// Latency percentiles are copied from the snapshot.
	snap := sampleSnapshot()
	rep = NewReport("http1", attack.Config{Target: "http://127.0.0.1:8080"}, snap, started, time.Second)
	if rep.LatencyMs.P50 != snap.LatencyP50Ms || rep.LatencyMs.P90 != snap.LatencyP90Ms ||
		rep.LatencyMs.P95 != snap.LatencyP95Ms || rep.LatencyMs.P99 != snap.LatencyP99Ms ||
		rep.LatencyMs.Max != snap.LatencyMaxMs {
		t.Errorf("latency_ms = %+v, want snapshot percentiles %+v", rep.LatencyMs, snap)
	}

	// started_at is normalised to UTC RFC3339.
	loc := time.FixedZone("BRT", -3*3600)
	rep = NewReport("http1", attack.Config{Target: "http://127.0.0.1:8080"}, engine.Snapshot{}, time.Date(2026, 12, 23, 12, 0, 0, 0, loc), time.Second)
	if rep.StartedAt != "2026-12-23T15:00:00Z" {
		t.Errorf("started_at = %q, want 2026-12-23T15:00:00Z", rep.StartedAt)
	}
}

func mustJSON(t *testing.T, r Report) []byte {
	t.Helper()
	data, err := r.JSON()
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	return data
}

func TestRenderTableHTTPWithSamples(t *testing.T) {
	started := time.Date(2026, 12, 23, 15, 0, 0, 0, time.UTC)
	rep := NewReport("http3", attack.Config{Target: "https://127.0.0.1:8443"}, sampleSnapshot(), started, 2*time.Second)
	out := renderTable(rep)

	lines := strings.Split(out, "\n")
	if lines[0] != "squall 0.1.0 — http3 → https://127.0.0.1:8443" {
		t.Errorf("header line = %q, want %q", lines[0], "squall 0.1.0 — http3 → https://127.0.0.1:8443")
	}
	if lines[1] != "" {
		t.Errorf("second line = %q, want a blank separator line", lines[1])
	}
	for _, want := range []string{
		"duration", "2.00s",
		"sent", "10 requests", "5.0 req/s",
		"responses", "3",
		"errors", "1",
		"success rate", "30.00%",
		"bytes sent", "1.0 KB", "0.00 Mbps",
		"bytes received", "150 B",
		"latency (ms)", "p50=", "p90=", "p95=", "p99=", "max=",
		"status classes", "2xx=2", "5xx=1",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("table missing %q:\n%s", want, out)
		}
	}
	for _, unwanted := range []string{"amplification", "packets/s", "syn_spoof"} {
		if strings.Contains(out, unwanted) {
			t.Errorf("HTTP table unexpectedly contains %q:\n%s", unwanted, out)
		}
	}
	// Every non-empty row after the header is indented and aligned.
	for _, line := range lines[2:] {
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "  ") {
			t.Errorf("row not indented: %q", line)
		}
	}
	if !strings.Contains(out, "  sent            10 requests (5.0 req/s)") {
		t.Errorf("sent row not aligned as expected:\n%s", out)
	}
	if !strings.Contains(out, "  status classes  2xx=2  5xx=1") {
		t.Errorf("status class row not aligned as expected:\n%s", out)
	}
}

func TestRenderTableNoSamplesAndPacketVectors(t *testing.T) {
	started := time.Date(2026, 12, 23, 15, 0, 0, 0, time.UTC)

	t.Run("http1 without latency samples", func(t *testing.T) {
		col := engine.NewCollector()
		col.AddSent(2, 200)
		col.AddResponse(200, 0, 6) // zero latency is not sampled
		rep := NewReport("http1", attack.Config{Target: "http://127.0.0.1:8080"}, col.Snapshot(), started, time.Second)
		out := renderTable(rep)
		if strings.Contains(out, "latency (ms)") {
			t.Errorf("table shows latency without samples:\n%s", out)
		}
		if !strings.Contains(out, "req/s") || !strings.Contains(out, "2xx=1") {
			t.Errorf("http1 table missing request rate or status class:\n%s", out)
		}

		// An empty run has no status classes and no latency samples.
		empty := renderTable(NewReport("http1", attack.Config{Target: "http://127.0.0.1:8080"}, engine.Snapshot{}, started, time.Second))
		if !strings.Contains(empty, "status classes  none") {
			t.Errorf("table should report empty status classes as none:\n%s", empty)
		}
		if strings.Contains(empty, "latency (ms)") {
			t.Errorf("empty run shows a latency row:\n%s", empty)
		}
	})

	t.Run("udp", func(t *testing.T) {
		col := engine.NewCollector()
		col.AddSent(100, 51200)
		col.AddResponse(0, 0, 51200)
		rep := NewReport("udp", attack.Config{Target: "127.0.0.1:5353"}, col.Snapshot(), started, 2*time.Second)
		out := renderTable(rep)
		for _, want := range []string{
			"squall 0.1.0 — udp → 127.0.0.1:5353",
			"100 packets (50.0 packets/s)",
			"amplification   1.00x",
			"status classes  none",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("udp table missing %q:\n%s", want, out)
			}
		}
		for _, unwanted := range []string{"req/s", "latency (ms)", "p50="} {
			if strings.Contains(out, unwanted) {
				t.Errorf("udp table unexpectedly contains %q:\n%s", unwanted, out)
			}
		}
	})

	t.Run("syn", func(t *testing.T) {
		col := engine.NewCollector()
		col.AddSent(40, 40*40)
		rep := NewReport("syn", attack.Config{Target: "127.0.0.1:8443", Spoof: true}, col.Snapshot(), started, time.Second)
		out := renderTable(rep)
		for _, want := range []string{
			"squall 0.1.0 — syn → 127.0.0.1:8443",
			"40 packets (40.0 packets/s)",
			"1.6 KB",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("syn table missing %q:\n%s", want, out)
			}
		}
		for _, unwanted := range []string{"amplification", "latency (ms)", "req/s", "syn_spoof"} {
			if strings.Contains(out, unwanted) {
				t.Errorf("syn table unexpectedly contains %q:\n%s", unwanted, out)
			}
		}
	})
}

func TestFormatBytes(t *testing.T) {
	cases := []struct {
		in   int64
		want string
	}{
		{0, "0 B"},
		{999, "999 B"},
		{1000, "1.0 KB"},
		{1500, "1.5 KB"},
		{999999, "1000.0 KB"},
		{1_000_000, "1.00 MB"},
		{1_500_000, "1.50 MB"},
		{2_500_000_000, "2.50 GB"},
	}
	for _, tc := range cases {
		if got := formatBytes(tc.in); got != tc.want {
			t.Errorf("formatBytes(%d) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestWriteReport(t *testing.T) {
	started := time.Date(2026, 12, 23, 15, 0, 0, 0, time.UTC)
	rep := NewReport("http1", attack.Config{Target: "http://127.0.0.1:8080"}, sampleSnapshot(), started, time.Second)

	t.Run("human table only", func(t *testing.T) {
		var out bytes.Buffer
		if err := writeReport(&out, rep, false, ""); err != nil {
			t.Fatalf("writeReport: %v", err)
		}
		if !strings.HasPrefix(out.String(), "squall 0.1.0 — http1 → http://127.0.0.1:8080\n") {
			t.Errorf("unexpected stdout:\n%s", out.String())
		}
	})

	t.Run("json to stdout and file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "report.json")
		var out bytes.Buffer
		if err := writeReport(&out, rep, true, path); err != nil {
			t.Fatalf("writeReport: %v", err)
		}
		fileData, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read json-out: %v", err)
		}
		if !bytes.Equal(fileData, out.Bytes()) {
			t.Error("--json-out file differs from the JSON printed to stdout")
		}
		m := decodeJSONMap(t, fileData)
		if m["vector"] != "http1" || m["sent"].(float64) != 10 {
			t.Errorf("json-out content unexpected: %v", m)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o644 {
			t.Errorf("json-out mode = %o, want 644", perm)
		}
	})

	t.Run("human table plus file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "report.json")
		var out bytes.Buffer
		if err := writeReport(&out, rep, false, path); err != nil {
			t.Fatalf("writeReport: %v", err)
		}
		if !strings.HasPrefix(out.String(), "squall 0.1.0 — http1") {
			t.Errorf("stdout should stay human-readable:\n%s", out.String())
		}
		fileData, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read json-out: %v", err)
		}
		decodeJSONMap(t, fileData)
	})

	t.Run("json-out failure still prints report", func(t *testing.T) {
		bad := filepath.Join(t.TempDir(), "missing-dir", "report.json")
		var out bytes.Buffer
		err := writeReport(&out, rep, true, bad)
		if err == nil {
			t.Fatal("writeReport succeeded with an unwritable --json-out path")
		}
		if !strings.Contains(err.Error(), "--json-out") {
			t.Errorf("error %q does not mention --json-out", err)
		}
		decodeJSONMap(t, out.Bytes())
	})
}

// syncBuffer is a goroutine-safe bytes.Buffer for capturing live output.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// waitFor polls b until it contains substr or the deadline expires.
func waitFor(t *testing.T, b *syncBuffer, substr string, within time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		s := b.String()
		if strings.Contains(s, substr) {
			return s
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for %q in output:\n%s", within, substr, s)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func TestFormatLiveLine(t *testing.T) {
	// Without latency samples or status classes the optional sections vanish.
	line := formatLiveLine(engine.Snapshot{Sent: 120, Responses: 118, Errors: 2}, 3, 40)
	if want := "[  3s] sent=120 (40/s) recv=118 errors=2"; line != want {
		t.Errorf("live line = %q, want %q", line, want)
	}
	if strings.Contains(line, "p50") || strings.Contains(line, "|") {
		t.Errorf("live line without samples should not show latency or separators: %q", line)
	}

	// With samples and status classes both are appended.
	snap := sampleSnapshot()
	line = formatLiveLine(snap, 12, 99.6)
	for _, want := range []string{
		"[ 12s] sent=10 (100/s) recv=3 errors=1",
		"p50=", "p95=", "p99=", "ms",
		"2xx=2", "5xx=1",
	} {
		if !strings.Contains(line, want) {
			t.Errorf("live line missing %q: %q", want, line)
		}
	}
	if strings.Contains(line, "3xx") || strings.Contains(line, "4xx") || strings.Contains(line, "1xx") {
		t.Errorf("live line shows zero-count status classes: %q", line)
	}
	if strings.Contains(line, "\n") {
		t.Errorf("live line contains a newline: %q", line)
	}
}

func TestLiveStatusTicks(t *testing.T) {
	col := engine.NewCollector()
	col.AddSent(100, 1000)
	col.AddResponse(200, 3*time.Millisecond, 30)
	col.AddResponse(503, 5*time.Millisecond, 30)
	col.AddSent(50, 500)

	var buf syncBuffer
	done := make(chan struct{})
	finished := make(chan struct{})
	started := time.Now()
	go func() {
		defer close(finished)
		liveStatus(&buf, col, started, 5*time.Millisecond, done)
	}()

	waitFor(t, &buf, "2xx=1", 2*time.Second)
	close(done)
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("liveStatus did not stop after done was closed")
	}

	out := buf.String()
	lines := 0
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if line == "" {
			continue
		}
		lines++
		if !strings.HasPrefix(line, "[") {
			t.Errorf("live line does not start with elapsed: %q", line)
		}
		for _, want := range []string{"sent=150", "/s)", "recv=2", "errors=0", "p50=", "p95=", "p99=", "2xx=1", "5xx=1"} {
			if !strings.Contains(line, want) {
				t.Errorf("live line missing %q: %q", want, line)
			}
		}
	}
	if lines < 1 {
		t.Fatal("liveStatus produced no output")
	}

	// After done is closed no further ticks are written.
	before := buf.String()
	time.Sleep(20 * time.Millisecond)
	if after := buf.String(); after != before {
		t.Errorf("liveStatus kept writing after done:\nbefore: %q\nafter:  %q", before, after)
	}
}
