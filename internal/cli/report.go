package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/giuskywalkerxyz/squall/internal/attack"
	"github.com/giuskywalkerxyz/squall/internal/engine"
	"github.com/giuskywalkerxyz/squall/internal/version"
)

// LatencyReport holds the latency percentiles of a run in milliseconds.
type LatencyReport struct {
	P50 float64 `json:"p50"`
	P90 float64 `json:"p90"`
	P95 float64 `json:"p95"`
	P99 float64 `json:"p99"`
	Max float64 `json:"max"`
}

// Report is the machine-readable summary of one squall run. It is printed
// as JSON with --json or written to a file with --json-out.
//
// Derived values: RequestsPerSecond is sent/elapsed, SendMbps and RecvMbps
// are bytes*8/elapsed/1e6, SuccessRate is responses/sent clamped to [0,1]
// (0 when nothing was sent) and Amplification is bytes_received/bytes_sent.
// Amplification is present only for the udp vector; SynSpoof only for syn.
type Report struct {
	Tool              string           `json:"tool"`
	Version           string           `json:"version"`
	Vector            string           `json:"vector"`
	Target            string           `json:"target"`
	StartedAt         string           `json:"started_at"`
	DurationSeconds   float64          `json:"duration_seconds"`
	Sent              int64            `json:"sent"`
	Responses         int64            `json:"responses"`
	Errors            int64            `json:"errors"`
	BytesSent         int64            `json:"bytes_sent"`
	BytesReceived     int64            `json:"bytes_received"`
	RequestsPerSecond float64          `json:"requests_per_second"`
	SendMbps          float64          `json:"send_mbps"`
	RecvMbps          float64          `json:"recv_mbps"`
	SuccessRate       float64          `json:"success_rate"`
	LatencyMs         LatencyReport    `json:"latency_ms"`
	StatusClass       map[string]int64 `json:"status_class"`
	Amplification     *float64         `json:"amplification,omitempty"`
	SynSpoof          *bool            `json:"syn_spoof,omitempty"`
}

// NewReport derives a Report from the collector snapshot of a run that
// started at startedAt and lasted elapsed.
func NewReport(vector string, cfg attack.Config, snap engine.Snapshot, startedAt time.Time, elapsed time.Duration) Report {
	secs := elapsed.Seconds()
	if secs < 0 {
		secs = 0
	}
	rep := Report{
		Tool:            version.Name,
		Version:         version.Version,
		Vector:          vector,
		Target:          cfg.Target,
		StartedAt:       startedAt.UTC().Format(time.RFC3339),
		DurationSeconds: secs,
		Sent:            snap.Sent,
		Responses:       snap.Responses,
		Errors:          snap.Errors,
		BytesSent:       snap.BytesSent,
		BytesReceived:   snap.BytesRecv,
		LatencyMs: LatencyReport{
			P50: snap.LatencyP50Ms,
			P90: snap.LatencyP90Ms,
			P95: snap.LatencyP95Ms,
			P99: snap.LatencyP99Ms,
			Max: snap.LatencyMaxMs,
		},
		StatusClass: statusClasses(snap),
	}
	if secs > 0 {
		rep.RequestsPerSecond = float64(snap.Sent) / secs
		rep.SendMbps = float64(snap.BytesSent) * 8 / secs / 1e6
		rep.RecvMbps = float64(snap.BytesRecv) * 8 / secs / 1e6
	}
	if snap.Sent > 0 {
		sr := float64(snap.Responses) / float64(snap.Sent)
		if sr > 1 {
			sr = 1
		}
		if sr < 0 {
			sr = 0
		}
		rep.SuccessRate = sr
	}
	switch vector {
	case "udp":
		amp := 0.0
		if snap.BytesSent > 0 {
			amp = float64(snap.BytesRecv) / float64(snap.BytesSent)
		}
		rep.Amplification = &amp
	case "syn":
		spoof := cfg.Spoof
		rep.SynSpoof = &spoof
	}
	return rep
}

// statusClasses maps the non-zero HTTP status classes of a snapshot to
// their labels ("2xx", "3xx", ...).
func statusClasses(snap engine.Snapshot) map[string]int64 {
	out := make(map[string]int64, 5)
	for class := 1; class <= 5; class++ {
		if n := snap.StatusClass[class]; n > 0 {
			out[fmt.Sprintf("%dxx", class)] = n
		}
	}
	return out
}

// JSON renders the report as indented JSON terminated by a newline.
func (r Report) JSON() ([]byte, error) {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// isPacketVector reports whether vector's units are packets rather than
// HTTP requests.
func isPacketVector(vector string) bool {
	return vector == "syn" || vector == "udp"
}

// formatBytes renders a byte count in decimal units that match the Mbps
// figures printed next to it.
func formatBytes(n int64) string {
	switch {
	case n < 1000:
		return fmt.Sprintf("%d B", n)
	case n < 1_000_000:
		return fmt.Sprintf("%.1f KB", float64(n)/1e3)
	case n < 1_000_000_000:
		return fmt.Sprintf("%.2f MB", float64(n)/1e6)
	default:
		return fmt.Sprintf("%.2f GB", float64(n)/1e9)
	}
}

// renderTable renders the human-readable report for stdout.
func renderTable(r Report) string {
	unit, rateUnit := "requests", "req/s"
	if isPacketVector(r.Vector) {
		unit, rateUnit = "packets", "packets/s"
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s %s — %s → %s\n\n", r.Tool, r.Version, r.Vector, r.Target)
	row := func(label, format string, args ...any) {
		fmt.Fprintf(&b, "  %-16s%s\n", label, fmt.Sprintf(format, args...))
	}

	row("duration", "%.2fs", r.DurationSeconds)
	row("sent", "%d %s (%.1f %s)", r.Sent, unit, r.RequestsPerSecond, rateUnit)
	row("responses", "%d", r.Responses)
	row("errors", "%d", r.Errors)
	row("success rate", "%.2f%%", r.SuccessRate*100)
	row("bytes sent", "%s (%.2f Mbps)", formatBytes(r.BytesSent), r.SendMbps)
	row("bytes received", "%s (%.2f Mbps)", formatBytes(r.BytesReceived), r.RecvMbps)
	if r.Amplification != nil {
		row("amplification", "%.2fx", *r.Amplification)
	}
	if !isPacketVector(r.Vector) && r.LatencyMs.Max > 0 {
		row("latency (ms)", "p50=%.2f  p90=%.2f  p95=%.2f  p99=%.2f  max=%.2f",
			r.LatencyMs.P50, r.LatencyMs.P90, r.LatencyMs.P95, r.LatencyMs.P99, r.LatencyMs.Max)
	}
	row("status classes", "%s", formatStatusClasses(r.StatusClass))
	return b.String()
}

// formatStatusClasses renders non-zero status classes in 1xx..5xx order.
func formatStatusClasses(classes map[string]int64) string {
	if len(classes) == 0 {
		return "none"
	}
	parts := make([]string, 0, len(classes))
	for class := 1; class <= 5; class++ {
		label := fmt.Sprintf("%dxx", class)
		if n := classes[label]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s=%d", label, n))
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, "  ")
}

// writeReport prints the report to stdout (human table or JSON) and, when
// jsonPath is non-empty, also writes the JSON report to that file.
func writeReport(stdout io.Writer, r Report, asJSON bool, jsonPath string) error {
	var errs []error

	data, err := r.JSON()
	if err != nil {
		return fmt.Errorf("encode report: %w", err)
	}
	if asJSON {
		if _, err := stdout.Write(data); err != nil {
			errs = append(errs, fmt.Errorf("write report: %w", err))
		}
	} else {
		if _, err := io.WriteString(stdout, renderTable(r)); err != nil {
			errs = append(errs, fmt.Errorf("write report: %w", err))
		}
	}
	if jsonPath != "" {
		if err := os.WriteFile(jsonPath, data, 0o644); err != nil {
			errs = append(errs, fmt.Errorf("write --json-out: %w", err))
		}
	}
	return errors.Join(errs...)
}
