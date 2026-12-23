package engine

import (
	"context"

	"golang.org/x/time/rate"
)

// Limiter is a thin wrapper around a token-bucket rate limiter. A nil
// *Limiter (or one built with perSec <= 0) means "unlimited" and Wait
// returns immediately.
type Limiter struct {
	l *rate.Limiter
}

// NewLimiter returns a shared limiter capped at perSec units per second.
// It returns nil when perSec <= 0 (no cap).
func NewLimiter(perSec int) *Limiter {
	if perSec <= 0 {
		return nil
	}
	return &Limiter{l: rate.NewLimiter(rate.Limit(perSec), 1)}
}

// Wait blocks until the caller may dispatch one more unit or ctx is done.
func (l *Limiter) Wait(ctx context.Context) error {
	if l == nil || l.l == nil {
		return ctx.Err()
	}
	return l.l.Wait(ctx)
}

// Limit reports the configured units per second (0 when unlimited).
func (l *Limiter) Limit() int {
	if l == nil || l.l == nil {
		return 0
	}
	return int(l.l.Limit())
}

// Split returns a limiter sharing the same rate scaled to perSec/parts, or
// nil when unlimited. It is used by the mixed vector to give each sub-vector
// a fair share of the global cap.
func (l *Limiter) Split(parts int) *Limiter {
	if l == nil || l.l == nil || parts < 1 {
		return nil
	}
	share := int(l.l.Limit()) / parts
	if share < 1 {
		share = 1
	}
	return NewLimiter(share)
}
