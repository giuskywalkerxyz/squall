package engine

import (
	"context"
	"testing"
	"time"
)

func TestNilLimiterUnlimited(t *testing.T) {
	for _, perSec := range []int{0, -1, -1000} {
		if l := NewLimiter(perSec); l != nil {
			t.Errorf("NewLimiter(%d) = %v, want nil (unlimited)", perSec, l)
		}
	}
	var l *Limiter // nil
	if got := l.Limit(); got != 0 {
		t.Errorf("nil.Limit() = %d, want 0", got)
	}
	if got := l.Split(3); got != nil {
		t.Errorf("nil.Split(3) = %v, want nil", got)
	}
	// Wait on a live context returns immediately with no error.
	if err := l.Wait(context.Background()); err != nil {
		t.Errorf("nil.Wait(live ctx) = %v, want nil", err)
	}
}

func TestLimiterLimit(t *testing.T) {
	l := NewLimiter(250)
	if l == nil {
		t.Fatal("NewLimiter(250) = nil")
	}
	if got := l.Limit(); got != 250 {
		t.Errorf("Limit() = %d, want 250", got)
	}
}

func TestLimiterRateCapHonoured(t *testing.T) {
	const perSec = 200
	l := NewLimiter(perSec)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()

	n := 0
	for {
		if err := l.Wait(ctx); err != nil {
			break
		}
		n++
	}
	// Over ~300ms at 200/s we expect ~60 permits plus the burst of 1. Bound it
	// generously so the test is not flaky on a loaded CI runner, but still
	// catches a limiter that hands out far too many tokens.
	if n < 10 {
		t.Errorf("granted %d permits in 300ms at %d/s, want >= 10", n, perSec)
	}
	if n > 150 {
		t.Errorf("granted %d permits in 300ms at %d/s, want <= 150 (cap not honoured)", n, perSec)
	}
}

func TestLimiterSplit(t *testing.T) {
	l := NewLimiter(90)
	s := l.Split(3)
	if s == nil {
		t.Fatal("Split(3) = nil, want a scaled limiter")
	}
	if got := s.Limit(); got != 30 {
		t.Errorf("Split(3).Limit() = %d, want 30", got)
	}
	// A share below 1 is clamped up to 1 so a sub-vector is never fully starved.
	small := NewLimiter(2).Split(5)
	if small == nil || small.Limit() != 1 {
		t.Errorf("NewLimiter(2).Split(5).Limit() = %v, want 1", small)
	}
	// parts < 1 yields nil.
	if got := l.Split(0); got != nil {
		t.Errorf("Split(0) = %v, want nil", got)
	}
	if got := l.Split(-2); got != nil {
		t.Errorf("Split(-2) = %v, want nil", got)
	}
}

func TestLimiterWaitCanceled(t *testing.T) {
	// A slow limiter (1/s) with burst 1: the first Wait is immediate, the
	// second blocks ~1s, so a cancelled context must unblock it with an error.
	l := NewLimiter(1)
	ctx, cancel := context.WithCancel(context.Background())
	if err := l.Wait(ctx); err != nil {
		t.Fatalf("first Wait = %v, want nil (burst)", err)
	}
	cancel()
	start := time.Now()
	if err := l.Wait(ctx); err == nil {
		t.Error("Wait on a cancelled context = nil, want an error")
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Errorf("Wait took %s to notice cancellation, want prompt return", elapsed)
	}
}

func TestLimiterWaitContextDeadline(t *testing.T) {
	l := NewLimiter(1)
	if err := l.Wait(context.Background()); err != nil {
		t.Fatalf("first Wait = %v, want nil", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	// The next permit is ~1s away; the 20ms deadline must fire first.
	if err := l.Wait(ctx); err == nil {
		t.Error("Wait past its deadline = nil, want context.DeadlineExceeded")
	}
}
