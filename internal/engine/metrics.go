// Package engine holds the shared plumbing every squall vector relies on:
// lock-free counters, a latency histogram and a global rate limiter.
package engine

import (
	"sync/atomic"
	"time"
)

// Histogram layout: 60 log-spaced buckets starting at 50µs, growing by 25%
// per bucket (the last finite bound is ≈ 32.6s), plus one overflow bucket.
const (
	histBuckets = 60
	histBaseNs  = 50_000.0 // 50µs in nanoseconds
	histGrowth  = 1.25
	histFirst   = histBaseNs * histGrowth
)

var histBounds = func() [histBuckets]float64 {
	var b [histBuckets]float64
	v := histFirst
	for i := 0; i < histBuckets; i++ {
		b[i] = v
		v *= histGrowth
	}
	return b
}()

// Collector is a concurrency-safe sink for everything a vector measures.
// All methods are safe to call on a nil-free Collector from any goroutine.
type Collector struct {
	sent      atomic.Int64
	responses atomic.Int64
	bytesSent atomic.Int64
	bytesRecv atomic.Int64
	errors    atomic.Int64
	status    [6]atomic.Int64 // index = HTTP status class (1..5)
	latCount  atomic.Int64
	latSumNs  atomic.Int64
	latMaxNs  atomic.Int64
	hist      [histBuckets + 1]atomic.Int64
}

// NewCollector returns a zeroed collector.
func NewCollector() *Collector { return &Collector{} }

// AddSent records n units dispatched (requests, streams or packets) that
// carried size bytes in total.
func (c *Collector) AddSent(n, size int64) {
	c.sent.Add(n)
	if size > 0 {
		c.bytesSent.Add(size)
	}
}

// AddResponse records one completed transaction: an HTTP status code (0 for
// non-HTTP vectors), the round-trip latency (0 when not measured) and the
// number of response bytes received.
func (c *Collector) AddResponse(status int, latency time.Duration, size int64) {
	c.responses.Add(1)
	if size > 0 {
		c.bytesRecv.Add(size)
	}
	if status >= 100 && status <= 599 {
		c.status[status/100].Add(1)
	}
	if latency > 0 {
		ns := float64(latency.Nanoseconds())
		c.latCount.Add(1)
		c.latSumNs.Add(latency.Nanoseconds())
		for {
			cur := c.latMaxNs.Load()
			if int64(ns) <= cur || c.latMaxNs.CompareAndSwap(cur, int64(ns)) {
				break
			}
		}
		idx := histBuckets
		for i := 0; i < histBuckets; i++ {
			if ns < histBounds[i] {
				idx = i
				break
			}
		}
		c.hist[idx].Add(1)
	}
}

// AddError records one failed transaction (timeout, reset, write error, ...).
func (c *Collector) AddError() { c.errors.Add(1) }

// AddBytesRecv records raw bytes received without counting a transaction
// (used by the UDP vector for replies it does not parse).
func (c *Collector) AddBytesRecv(n int64) {
	if n > 0 {
		c.bytesRecv.Add(n)
	}
}

// Snapshot is an immutable point-in-time view of a Collector.
type Snapshot struct {
	Sent           int64    `json:"sent"`
	Responses      int64    `json:"responses"`
	Errors         int64    `json:"errors"`
	BytesSent      int64    `json:"bytes_sent"`
	BytesRecv      int64    `json:"bytes_received"`
	StatusClass    [6]int64 `json:"status_class"`
	LatencySamples int64    `json:"latency_samples"`
	LatencyP50Ms   float64  `json:"latency_p50_ms"`
	LatencyP90Ms   float64  `json:"latency_p90_ms"`
	LatencyP95Ms   float64  `json:"latency_p95_ms"`
	LatencyP99Ms   float64  `json:"latency_p99_ms"`
	LatencyMaxMs   float64  `json:"latency_max_ms"`
}

// Snapshot reads the counters and derives latency percentiles.
func (c *Collector) Snapshot() Snapshot {
	s := Snapshot{
		Sent:           c.sent.Load(),
		Responses:      c.responses.Load(),
		Errors:         c.errors.Load(),
		BytesSent:      c.bytesSent.Load(),
		BytesRecv:      c.bytesRecv.Load(),
		LatencySamples: c.latCount.Load(),
		LatencyMaxMs:   nsToMs(c.latMaxNs.Load()),
	}
	for i := range c.status {
		s.StatusClass[i] = c.status[i].Load()
	}
	if n := s.LatencySamples; n > 0 {
		s.LatencyP50Ms = c.percentileMs(0.50, n)
		s.LatencyP90Ms = c.percentileMs(0.90, n)
		s.LatencyP95Ms = c.percentileMs(0.95, n)
		s.LatencyP99Ms = c.percentileMs(0.99, n)
		// Percentiles are bucket upper bounds; clamp them to the exact
		// observed maximum so a report never shows p99 > max.
		s.LatencyP50Ms = min(s.LatencyP50Ms, s.LatencyMaxMs)
		s.LatencyP90Ms = min(s.LatencyP90Ms, s.LatencyMaxMs)
		s.LatencyP95Ms = min(s.LatencyP95Ms, s.LatencyMaxMs)
		s.LatencyP99Ms = min(s.LatencyP99Ms, s.LatencyMaxMs)
	}
	return s
}

// percentileMs returns the upper bound (ms) of the bucket in which the
// requested quantile falls. Approximate by design: it costs O(buckets) and
// never allocates.
func (c *Collector) percentileMs(q float64, total int64) float64 {
	target := int64(q*float64(total) + 0.999999)
	if target < 1 {
		target = 1
	}
	var cum int64
	for i := 0; i <= histBuckets; i++ {
		cum += c.hist[i].Load()
		if cum >= target {
			if i == histBuckets {
				return nsToMs(int64(histBounds[histBuckets-1]))
			}
			return nsToMs(int64(histBounds[i]))
		}
	}
	return 0
}

func nsToMs(ns int64) float64 { return float64(ns) / 1e6 }
