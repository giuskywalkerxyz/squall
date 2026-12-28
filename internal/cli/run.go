package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/giuskywalkerxyz/squall/internal/attack"
	"github.com/giuskywalkerxyz/squall/internal/engine"
	"github.com/giuskywalkerxyz/squall/internal/version"
)

// Run defaults.
const (
	defaultHTTPTarget    = "https://127.0.0.1:8443"
	defaultSYNTarget     = "127.0.0.1:8443"
	defaultUDPTarget     = "127.0.0.1:5353"
	defaultDuration      = 10 * time.Second
	defaultTimeout       = 5 * time.Second
	defaultHTTPWorkers   = 50
	defaultPacketWorkers = 4

	// liveInterval is how often the live status line is written to stderr.
	liveInterval = time.Second
)

// runFlags holds everything the run subcommands accept: the vector config
// handed to attack.Config plus the CLI-only switches.
type runFlags struct {
	cfg        attack.Config
	authorized bool
	quiet      bool
	jsonStdout bool
	jsonFile   string
}

// vectorKind classifies a vector for default selection: "syn" and "udp"
// are packet-based, everything else is treated as an HTTP-style vector.
func vectorKind(vector string) string {
	switch vector {
	case "syn":
		return "syn"
	case "udp":
		return "udp"
	default:
		return "http"
	}
}

// newRunFlagSet registers the flags of `squall <vector>` and returns the
// flag set together with the runFlags it populates.
func newRunFlagSet(vector string) (*flag.FlagSet, *runFlags) {
	rf := &runFlags{}
	fs := flag.NewFlagSet("squall "+vector, flag.ContinueOnError)
	kind := vectorKind(vector)

	defTarget := defaultHTTPTarget
	defWorkers := defaultHTTPWorkers
	switch kind {
	case "syn":
		defTarget = defaultSYNTarget
		defWorkers = defaultPacketWorkers
	case "udp":
		defTarget = defaultUDPTarget
		defWorkers = defaultPacketWorkers
	}

	fs.StringVar(&rf.cfg.Target, "target", defTarget, "target `URL` (HTTP vectors) or host:port (syn, udp)")
	fs.DurationVar(&rf.cfg.Duration, "duration", defaultDuration, "total run `DURATION`")
	fs.DurationVar(&rf.cfg.Timeout, "timeout", defaultTimeout, "per-operation `TIMEOUT`")
	fs.IntVar(&rf.cfg.Rate, "rate", 0, "global `RATE` cap in units per second (0 = unlimited)")
	fs.IntVar(&rf.cfg.Workers, "workers", defWorkers, "number of concurrent `WORKERS` (connections)")
	fs.BoolVar(&rf.authorized, "authorized", false, "confirm you own or are authorized to test a non-loopback target")
	fs.BoolVar(&rf.quiet, "quiet", false, "suppress the start banner and live status line")
	fs.BoolVar(&rf.quiet, "q", false, "alias for --quiet")
	fs.BoolVar(&rf.jsonStdout, "json", false, "print the JSON report to stdout instead of the human table")
	fs.StringVar(&rf.jsonFile, "json-out", "", "also write the JSON report to `PATH`")

	switch kind {
	case "http":
		fs.BoolVar(&rf.cfg.Insecure, "insecure", false, "skip TLS certificate verification")
		fs.StringVar(&rf.cfg.Method, "method", http.MethodGet, "HTTP `METHOD`")
		fs.StringVar(&rf.cfg.Path, "path", "/", "request `PATH`")
		fs.IntVar(&rf.cfg.BodySize, "body-size", 0, "request body `SIZE` in bytes")
		fs.Var((*stringList)(&rf.cfg.Headers), "header", "extra request header in `\"Name: Value\"` form (repeatable)")
		fs.BoolVar(&rf.cfg.CacheBust, "cache-bust", false, "append a random query parameter to every request")
		fs.StringVar(&rf.cfg.UserAgent, "user-agent", version.Name+"/"+version.Version, "`USER_AGENT` header value")
		switch vector {
		case "http2":
			fs.BoolVar(&rf.cfg.RapidReset, "rapid-reset", false, "send HEADERS then RST_STREAM (CVE-2023-44487)")
		case "http3":
			fs.BoolVar(&rf.cfg.ZeroRTT, "zero-rtt", true, "allow 0-RTT on resumed QUIC sessions")
		}
	case "syn":
		fs.BoolVar(&rf.cfg.Spoof, "spoof", true, "randomise the source IP of every SYN packet")
		fs.StringVar(&rf.cfg.SourceIP, "source-ip", "", "fixed source `IP` when --spoof=false (default: kernel choice)")
	case "udp":
		fs.StringVar(&rf.cfg.Preset, "preset", "raw", "payload `PRESET`: raw, dns, ntp, memcached, cldap, ssdp")
		fs.IntVar(&rf.cfg.PayloadSize, "payload-size", 512, "raw payload `SIZE` in bytes")
	}
	return fs, rf
}

// validateRunConfig rejects out-of-range flag values before anything runs.
func validateRunConfig(cfg *attack.Config) error {
	switch {
	case strings.TrimSpace(cfg.Target) == "":
		return errors.New("--target must not be empty")
	case cfg.Duration <= 0:
		return errors.New("--duration must be greater than 0")
	case cfg.Timeout <= 0:
		return errors.New("--timeout must be greater than 0")
	case cfg.Rate < 0:
		return errors.New("--rate must be 0 (unlimited) or greater")
	case cfg.Workers < 1:
		return errors.New("--workers must be at least 1")
	case cfg.BodySize < 0:
		return errors.New("--body-size must not be negative")
	case cfg.PayloadSize < 0:
		return errors.New("--payload-size must not be negative")
	}
	return nil
}

// rateLabel renders a --rate value for banners.
func rateLabel(rate int) string {
	if rate <= 0 {
		return "unlimited"
	}
	return fmt.Sprintf("%d/s", rate)
}

// isCleanFinish reports whether a vector's Run error is the normal result
// of the run deadline or an interrupt rather than a failure.
func isCleanFinish(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)
}

// cmdRun implements `squall <vector> [flags]`.
func cmdRun(vector string, args []string, stdout, stderr io.Writer) int {
	fs, rf := newRunFlagSet(vector)
	desc := vectorDescriptions[vector]
	if desc == "" {
		desc = "Run the " + vector + " vector."
	}
	if code, ok := parseFlags(fs, args, desc, stdout, stderr); !ok {
		return code
	}

	if err := validateRunConfig(&rf.cfg); err != nil {
		fmt.Fprintf(stderr, "squall %s: %v\n", vector, err)
		return ExitUsage
	}
	host, err := TargetHost(vector, rf.cfg.Target)
	if err != nil {
		fmt.Fprintf(stderr, "squall %s: %v\n", vector, err)
		return ExitUsage
	}
	if err := CheckAuthorized(host, rf.authorized); err != nil {
		fmt.Fprintln(stderr, err)
		return ExitUsage
	}

	att, err := attack.New(vector)
	if err != nil {
		fmt.Fprintf(stderr, "squall %s: %v\n", vector, err)
		return ExitError
	}

	// SIGINT/SIGTERM end the run cleanly; the deadline lives in ctx.
	sigCtx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	ctx, cancel := context.WithTimeout(sigCtx, rf.cfg.Duration)
	defer cancel()

	col := engine.NewCollector()
	lim := engine.NewLimiter(rf.cfg.Rate)

	started := time.Now()
	if !rf.quiet {
		writeBanner(stderr)
		fmt.Fprintf(stderr, "%s %s — %s → %s (workers=%d, rate=%s, duration=%s, timeout=%s)\n",
			version.Name, version.Version, vector, rf.cfg.Target, rf.cfg.Workers,
			rateLabel(rf.cfg.Rate), rf.cfg.Duration, rf.cfg.Timeout)
	}

	done := make(chan struct{})
	var liveWG sync.WaitGroup
	if !rf.quiet {
		liveWG.Add(1)
		go func() {
			defer liveWG.Done()
			liveStatus(stderr, col, started, liveInterval, done)
		}()
	}

	runErr := att.Run(ctx, rf.cfg, col, lim)
	elapsed := time.Since(started)
	close(done)
	liveWG.Wait()

	rep := NewReport(vector, rf.cfg, col.Snapshot(), started, elapsed)
	exit := ExitOK
	if err := writeReport(stdout, rep, rf.jsonStdout, rf.jsonFile); err != nil {
		fmt.Fprintf(stderr, "squall %s: %v\n", vector, err)
		exit = ExitError
	}
	if runErr != nil && !isCleanFinish(runErr) {
		fmt.Fprintf(stderr, "squall %s: %v\n", vector, runErr)
		exit = ExitError
	}
	return exit
}

// liveStatus writes one compact status line to w every interval until done
// is closed. The rate shown is the average over the last interval.
func liveStatus(w io.Writer, col *engine.Collector, started time.Time, interval time.Duration, done <-chan struct{}) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	prevSent := int64(0)
	prevTime := started
	for {
		select {
		case <-done:
			return
		case now := <-ticker.C:
			snap := col.Snapshot()
			elapsed := now.Sub(started).Seconds()
			dt := now.Sub(prevTime).Seconds()
			rate := 0.0
			if dt > 0 {
				rate = float64(snap.Sent-prevSent) / dt
			}
			prevSent, prevTime = snap.Sent, now
			fmt.Fprintln(w, formatLiveLine(snap, elapsed, rate))
		}
	}
}

// formatLiveLine renders one live status line: elapsed seconds, sent with
// its interval rate, completed responses, errors, p50/p95/p99 latency when
// samples exist, and non-zero HTTP status classes.
func formatLiveLine(snap engine.Snapshot, elapsedSec, sentPerSec float64) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[%3ds] sent=%d (%.0f/s) recv=%d errors=%d",
		int(elapsedSec), snap.Sent, sentPerSec, snap.Responses, snap.Errors)
	if snap.LatencySamples > 0 {
		fmt.Fprintf(&b, " | p50=%.2fms p95=%.2fms p99=%.2fms",
			snap.LatencyP50Ms, snap.LatencyP95Ms, snap.LatencyP99Ms)
	}
	classes := make([]string, 0, 5)
	for class := 1; class <= 5; class++ {
		if n := snap.StatusClass[class]; n > 0 {
			classes = append(classes, fmt.Sprintf("%dxx=%d", class, n))
		}
	}
	if len(classes) > 0 {
		b.WriteString(" | ")
		b.WriteString(strings.Join(classes, " "))
	}
	return b.String()
}
