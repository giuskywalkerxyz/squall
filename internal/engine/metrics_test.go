package engine

import (
	"sync"
	"testing"
	"time"
)

func TestCollectorTotals(t *testing.T) {
	c := NewCollector()
	c.AddSent(3, 300)
	c.AddSent(2, 200)
	c.AddResponse(200, 5*time.Millisecond, 50)
	c.AddResponse(404, 7*time.Millisecond, 40)
	c.AddError()
	c.AddError()
	c.AddBytesRecv(11)

	s := c.Snapshot()
	if s.Sent != 5 {
		t.Errorf("Sent = %d, want 5", s.Sent)
	}
	if s.BytesSent != 500 {
		t.Errorf("BytesSent = %d, want 500", s.BytesSent)
	}
	if s.Responses != 2 {
		t.Errorf("Responses = %d, want 2", s.Responses)
	}
	if s.Errors != 2 {
		t.Errorf("Errors = %d, want 2", s.Errors)
	}
	// BytesRecv = 50 + 40 (from responses) + 11 (explicit) = 101.
	if s.BytesRecv != 101 {
		t.Errorf("BytesRecv = %d, want 101", s.BytesRecv)
	}
	if s.LatencySamples != 2 {
		t.Errorf("LatencySamples = %d, want 2", s.LatencySamples)
	}
}

// Non-positive sizes and a zero latency must not move the byte/sample totals.
func TestCollectorIgnoresNonPositive(t *testing.T) {
	c := NewCollector()
	c.AddSent(1, 0)           // size 0: no bytes
	c.AddSent(1, -5)          // negative size: no bytes
	c.AddResponse(200, 0, 0)  // zero latency and zero size
	c.AddResponse(200, 0, -3) // negative size
	c.AddBytesRecv(0)
	c.AddBytesRecv(-9)

	s := c.Snapshot()
	if s.Sent != 2 {
		t.Errorf("Sent = %d, want 2", s.Sent)
	}
	if s.BytesSent != 0 {
		t.Errorf("BytesSent = %d, want 0", s.BytesSent)
	}
	if s.Responses != 2 {
		t.Errorf("Responses = %d, want 2", s.Responses)
	}
	if s.BytesRecv != 0 {
		t.Errorf("BytesRecv = %d, want 0", s.BytesRecv)
	}
	if s.LatencySamples != 0 {
		t.Errorf("LatencySamples = %d, want 0 (zero latency is not sampled)", s.LatencySamples)
	}
	if s.LatencyMaxMs != 0 {
		t.Errorf("LatencyMaxMs = %v, want 0", s.LatencyMaxMs)
	}
}

func TestStatusClassBucketing(t *testing.T) {
	c := NewCollector()
	// One of each valid class.
	for _, code := range []int{100, 200, 302, 404, 503} {
		c.AddResponse(code, 0, 0)
	}
	// Boundary codes that still count: 199->1xx, 599->5xx.
	c.AddResponse(199, 0, 0)
	c.AddResponse(599, 0, 0)
	// Out-of-range codes are counted as responses but bucketed nowhere.
	for _, code := range []int{0, 99, 600, 1000, -5} {
		c.AddResponse(code, 0, 0)
	}

	s := c.Snapshot()
	if s.Responses != 12 {
		t.Fatalf("Responses = %d, want 12", s.Responses)
	}
	want := [6]int64{0, 2, 1, 1, 1, 2} // index 0 unused; 1xx=2,2xx=1,3xx=1,4xx=1,5xx=2
	if s.StatusClass != want {
		t.Errorf("StatusClass = %v, want %v", s.StatusClass, want)
	}
	var classed int64
	for i := 1; i <= 5; i++ {
		classed += s.StatusClass[i]
	}
	if classed != 7 {
		t.Errorf("sum of status classes = %d, want 7 (5 out-of-range ignored)", classed)
	}
	if s.StatusClass[0] != 0 {
		t.Errorf("StatusClass[0] = %d, want 0 (never used)", s.StatusClass[0])
	}
}

func TestLatencyPercentilesOrdered(t *testing.T) {
	c := NewCollector()
	// 100 evenly spread samples from 1ms to 100ms.
	for i := 1; i <= 100; i++ {
		c.AddResponse(200, time.Duration(i)*time.Millisecond, 0)
	}
	s := c.Snapshot()
	if s.LatencySamples != 100 {
		t.Fatalf("LatencySamples = %d, want 100", s.LatencySamples)
	}
	ps := []float64{s.LatencyP50Ms, s.LatencyP90Ms, s.LatencyP95Ms, s.LatencyP99Ms}
	names := []string{"p50", "p90", "p95", "p99"}
	for i, p := range ps {
		if p <= 0 {
			t.Errorf("%s = %v, want > 0", names[i], p)
		}
		if p > s.LatencyMaxMs {
			t.Errorf("%s = %v exceeds max %v", names[i], p, s.LatencyMaxMs)
		}
	}
	// Monotonic non-decreasing across the quantiles.
	for i := 1; i < len(ps); i++ {
		if ps[i] < ps[i-1] {
			t.Errorf("%s (%v) < %s (%v): percentiles not ordered", names[i], ps[i], names[i-1], ps[i-1])
		}
	}
	// The maximum observed latency is ~100ms.
	if s.LatencyMaxMs < 99 || s.LatencyMaxMs > 101 {
		t.Errorf("LatencyMaxMs = %v, want ~100", s.LatencyMaxMs)
	}
}

// A percentile bucket's upper bound can exceed the observed max; Snapshot must
// clamp it so a report never shows p99 > max (the lead's recent change).
func TestLatencyClampedToMax(t *testing.T) {
	c := NewCollector()
	// A single tiny sample: its bucket upper bound (62.5µs) is well above the
	// true value, so every percentile must be clamped down to the max.
	c.AddResponse(200, 10*time.Microsecond, 0)
	s := c.Snapshot()
	if s.LatencyMaxMs <= 0 {
		t.Fatalf("LatencyMaxMs = %v, want > 0", s.LatencyMaxMs)
	}
	for _, p := range []float64{s.LatencyP50Ms, s.LatencyP90Ms, s.LatencyP95Ms, s.LatencyP99Ms} {
		if p > s.LatencyMaxMs {
			t.Errorf("percentile %v exceeds clamped max %v", p, s.LatencyMaxMs)
		}
	}
	// The max is the exact observed value, 0.01ms.
	if s.LatencyMaxMs < 0.009 || s.LatencyMaxMs > 0.011 {
		t.Errorf("LatencyMaxMs = %v, want ~0.01ms", s.LatencyMaxMs)
	}
}

// A latency above the last finite histogram bound lands in the overflow bucket;
// the percentile then reports the last finite bound and is clamped to the max.
func TestHistogramOverflow(t *testing.T) {
	c := NewCollector()
	big := 60 * time.Second // > the ~32.6s last finite bound
	c.AddResponse(200, big, 0)
	s := c.Snapshot()
	if s.LatencySamples != 1 {
		t.Fatalf("LatencySamples = %d, want 1", s.LatencySamples)
	}
	wantMax := float64(big.Nanoseconds()) / 1e6
	if s.LatencyMaxMs < wantMax-1 || s.LatencyMaxMs > wantMax+1 {
		t.Errorf("LatencyMaxMs = %v, want ~%v", s.LatencyMaxMs, wantMax)
	}
	// The percentile bucket upper bound (~32.6s) is below the real max, so it
	// is returned as-is (not clamped up) and stays positive and <= max.
	lastBound := nsToMs(int64(histBounds[histBuckets-1]))
	for _, p := range []float64{s.LatencyP50Ms, s.LatencyP99Ms} {
		if p <= 0 || p > s.LatencyMaxMs {
			t.Errorf("overflow percentile = %v, want in (0, %v]", p, s.LatencyMaxMs)
		}
		if p < lastBound*0.9 {
			t.Errorf("overflow percentile = %v, want near the last finite bound %v", p, lastBound)
		}
	}
}

func TestSnapshotNoSamples(t *testing.T) {
	s := NewCollector().Snapshot()
	if s != (Snapshot{}) {
		t.Errorf("empty Snapshot = %+v, want zero value", s)
	}
}

func TestCollectorConcurrent(t *testing.T) {
	c := NewCollector()
	const goroutines, iters = 32, 500
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for g := 0; g < goroutines; g++ {
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				c.AddSent(1, 10)
				c.AddResponse(200, time.Millisecond, 5)
				c.AddError()
				c.AddBytesRecv(1)
			}
		}()
	}
	wg.Wait()

	s := c.Snapshot()
	total := int64(goroutines * iters)
	if s.Sent != total {
		t.Errorf("Sent = %d, want %d", s.Sent, total)
	}
	if s.BytesSent != total*10 {
		t.Errorf("BytesSent = %d, want %d", s.BytesSent, total*10)
	}
	if s.Responses != total {
		t.Errorf("Responses = %d, want %d", s.Responses, total)
	}
	if s.Errors != total {
		t.Errorf("Errors = %d, want %d", s.Errors, total)
	}
	// BytesRecv = 5 per response + 1 per AddBytesRecv.
	if s.BytesRecv != total*6 {
		t.Errorf("BytesRecv = %d, want %d", s.BytesRecv, total*6)
	}
	if s.LatencySamples != total {
		t.Errorf("LatencySamples = %d, want %d", s.LatencySamples, total)
	}
	if s.StatusClass[2] != total {
		t.Errorf("StatusClass[2] = %d, want %d", s.StatusClass[2], total)
	}
	// Every sample was 1ms, so max is ~1ms and percentiles never exceed it.
	for _, p := range []float64{s.LatencyP50Ms, s.LatencyP90Ms, s.LatencyP95Ms, s.LatencyP99Ms} {
		if p > s.LatencyMaxMs {
			t.Errorf("percentile %v exceeds max %v under concurrency", p, s.LatencyMaxMs)
		}
	}
}
