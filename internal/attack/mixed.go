package attack

import (
	"context"
	"errors"
	"fmt"

	"github.com/giuskywalkerxyz/squall/internal/engine"
)

// mixedAttacker is the "mixed" vector: it runs http1, normal-mode http2 and
// http3 at the same time against one https target so a single run exercises
// all three application-layer stacks. Workers are split as evenly as possible
// with at least one per sub-vector, the global limiter is split into three
// equal shares (lim.Split(3) per sub-vector, so the combined cap still equals
// the configured rate), and every sub-vector reports into the same Collector
// so the report aggregates all three.
//
// Config.RapidReset is ignored by mixed; http2 always runs in normal mode.
type mixedAttacker struct{}

func init() { Register("mixed", func() Attacker { return mixedAttacker{} }) }

// Run implements Attacker.
func (mixedAttacker) Run(ctx context.Context, cfg Config, col *engine.Collector, lim *engine.Limiter) error {
	u, err := validateTarget(cfg.Target)
	if err != nil {
		return err
	}
	if u.Scheme != "https" {
		return fmt.Errorf("target must be an https URL (got %q)", cfg.Target)
	}

	w1, w2, w3 := splitWorkers(effectiveWorkers(cfg))
	var l1, l2, l3 *engine.Limiter
	if lim != nil {
		// Each Split call returns an independent limiter capped at rate/3;
		// together they add up to the original global cap.
		l1, l2, l3 = lim.Split(3), lim.Split(3), lim.Split(3)
	}

	c1, c2, c3 := cfg, cfg, cfg
	c1.Workers = w1
	c2.Workers = w2
	c2.RapidReset = false
	c3.Workers = w3

	errCh := make(chan error, 3)
	go func() { errCh <- vectorErr("http1", runHTTP1(ctx, c1, col, l1)) }()
	go func() { errCh <- vectorErr("http2", runHTTP2(ctx, c2, col, l2)) }()
	go func() { errCh <- vectorErr("http3", runHTTP3(ctx, c3, col, l3)) }()

	var firstErr error
	for i := 0; i < 3; i++ {
		err := <-errCh
		if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			continue
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// vectorErr tags a sub-vector failure with its name so a mixed run reports
// which of the three stacks failed. nil stays nil.
func vectorErr(name string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", name, err)
}

// splitWorkers divides n workers among three sub-vectors, giving the
// remainder to the first ones and guaranteeing at least one worker each
// (so n < 3 yields 1, 1, 1).
func splitWorkers(n int) (int, int, int) {
	if n < 3 {
		return 1, 1, 1
	}
	base, rem := n/3, n%3
	a, b, c := base, base, base
	if rem >= 1 {
		a++
	}
	if rem >= 2 {
		b++
	}
	return a, b, c
}
