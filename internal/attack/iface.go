// Package attack implements the squall traffic vectors. Every vector
// registers a constructor under a short name and implements Attacker.
package attack

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/giuskywalkerxyz/squall/internal/engine"
)

// Config is the fully-resolved, vector-agnostic run configuration handed to
// an Attacker. The CLI parses flags into this struct; vectors validate only
// the fields they use.
type Config struct {
	// Common
	Target   string        // URL for HTTP vectors, host:port for syn/udp
	Duration time.Duration // informational; the run deadline lives in ctx
	Timeout  time.Duration // per-operation timeout
	Rate     int           // global cap in units/second; 0 = unlimited
	Workers  int           // concurrent workers/connections
	Insecure bool          // skip TLS verification (HTTP vectors)

	// HTTP vectors
	Method     string   // GET, POST, HEAD, ...
	Path       string   // request path, e.g. "/"
	BodySize   int      // request body bytes (POST/PUT)
	Headers    []string // extra "Name: Value" headers
	CacheBust  bool     // append a random query parameter to every request
	UserAgent  string
	RapidReset bool // http2: CVE-2023-44487 rapid-reset mode
	ZeroRTT    bool // http3: allow 0-RTT on resumed sessions

	// SYN vector
	Spoof    bool   // randomise the source IP
	SourceIP string // fixed source IP when Spoof is false ("" = kernel choice)

	// UDP vector
	Preset      string // raw | dns | ntp | memcached | cldap | ssdp
	PayloadSize int    // raw payload bytes
}

// Attacker is one traffic vector. Run must block until ctx is done (or a
// fatal error occurs), honour lim (nil = unlimited) before every unit it
// dispatches, and report everything through col. Run returning nil after ctx
// cancellation is a clean finish; a non-nil error is reported as fatal.
type Attacker interface {
	Run(ctx context.Context, cfg Config, col *engine.Collector, lim *engine.Limiter) error
}

// Constructor builds a stateless Attacker instance.
type Constructor func() Attacker

var (
	mu       sync.RWMutex
	registry = map[string]Constructor{}
)

// Register adds a vector constructor under name. It panics on duplicates or
// empty names so mistakes surface at init time.
func Register(name string, c Constructor) {
	mu.Lock()
	defer mu.Unlock()
	if name == "" || c == nil {
		panic("attack: invalid registration")
	}
	if _, dup := registry[name]; dup {
		panic("attack: duplicate vector " + name)
	}
	registry[name] = c
}

// New returns a fresh Attacker for the named vector.
func New(name string) (Attacker, error) {
	mu.RLock()
	c, ok := registry[name]
	mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("unknown vector %q (available: %v)", name, Names())
	}
	return c(), nil
}

// Names returns the registered vector names in alphabetical order.
func Names() []string {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]string, 0, len(registry))
	for n := range registry {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
