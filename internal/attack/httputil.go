package attack

import (
	"bytes"
	"context"
	crand "crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/giuskywalkerxyz/squall/internal/engine"
	"github.com/giuskywalkerxyz/squall/internal/version"
)

// defaultTimeout is used whenever Config.Timeout is unset (<= 0).
const defaultTimeout = 5 * time.Second

// DefaultUserAgent returns the stock User-Agent, "squall/<version>".
func DefaultUserAgent() string { return version.Name + "/" + version.Version }

// validateTarget parses raw as an absolute http or https URL with a host.
// HTTP vectors call this before touching any socket so typos fail fast with a
// clear message instead of surfacing as per-request errors.
func validateTarget(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("target URL is empty")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid target URL %q: %w", raw, err)
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("target URL %q must be absolute with scheme http or https", raw)
	}
	if u.Host == "" || u.Hostname() == "" {
		return nil, fmt.Errorf("target URL %q has no host", raw)
	}
	return u, nil
}

// tlsConfigFor builds the client TLS configuration shared by the HTTP
// vectors: SNI from the URL host, optional verification skip and the ALPN
// protocol list the caller's transport needs.
func tlsConfigFor(u *url.URL, cfg Config, nextProtos []string, minVersion uint16) *tls.Config {
	return &tls.Config{
		ServerName:         u.Hostname(),
		InsecureSkipVerify: cfg.Insecure, //nolint:gosec // --insecure is an explicit operator choice for lab/self-signed targets
		NextProtos:         nextProtos,
		MinVersion:         minVersion,
	}
}

// effectiveWorkers clamps the worker count to at least one.
func effectiveWorkers(cfg Config) int {
	if cfg.Workers < 1 {
		return 1
	}
	return cfg.Workers
}

// effectiveTimeout returns the per-operation timeout, defaulting when unset.
func effectiveTimeout(cfg Config) time.Duration {
	if cfg.Timeout <= 0 {
		return defaultTimeout
	}
	return cfg.Timeout
}

// newRand returns a per-worker PRNG seeded from the OS. math/rand/v2 PCG is
// cheap enough to call several times per packet and is not shared between
// goroutines, so the hot loops stay contention-free.
func newRand() *rand.Rand {
	var seed [16]byte
	_, _ = crand.Read(seed[:])
	return rand.New(rand.NewPCG(binary.LittleEndian.Uint64(seed[0:8]), binary.LittleEndian.Uint64(seed[8:16])))
}

// cacheBustToken returns a fresh 64-bit random token rendered in base 36.
func cacheBustToken() string {
	return strconv.FormatUint(rand.Uint64(), 36)
}

// sleepCtx waits for d or until ctx is done. It reports false when ctx ended.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// headerPair is one parsed "Name: Value" entry from Config.Headers.
type headerPair struct {
	name  string
	value string
}

// parseHeaders splits and validates the operator-supplied header list. Entries
// keep their order; duplicates are preserved so they can be sent repeatedly.
func parseHeaders(raw []string) ([]headerPair, error) {
	out := make([]headerPair, 0, len(raw))
	for i, h := range raw {
		name, value, ok := strings.Cut(h, ":")
		name = strings.TrimSpace(name)
		if !ok || name == "" {
			return nil, fmt.Errorf("invalid header %q (entry %d): want \"Name: Value\"", h, i+1)
		}
		if !validHeaderName(name) {
			return nil, fmt.Errorf("invalid header name %q (entry %d)", name, i+1)
		}
		value = strings.TrimSpace(value)
		if strings.ContainsAny(value, "\r\n") {
			return nil, fmt.Errorf("invalid header %q (entry %d): value contains CR or LF", h, i+1)
		}
		out = append(out, headerPair{name: name, value: value})
	}
	return out, nil
}

// validHeaderName reports whether name is an RFC 7230 token.
func validHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c <= ' ' || c >= 0x7f || strings.IndexByte("()<>@,;:\\\"/[]?={}", c) >= 0 {
			return false
		}
	}
	return true
}

// deterministicBody returns n bytes of a fixed, repeatable pattern so every
// request in a run carries the same body ("abcdefghijklmnopqrstuvwxyz...").
func deterministicBody(n int) []byte {
	if n <= 0 {
		return nil
	}
	b := make([]byte, n)
	for i := range b {
		b[i] = byte('a' + i%26)
	}
	return b
}

// requestBuilder turns a Config into ready-to-send *http.Request values. It is
// immutable after construction except for the method override the http3
// vector applies, so all workers can share one instance.
type requestBuilder struct {
	method    string
	base      *url.URL // scheme + host only
	path      string   // absolute request path, may contain percent-escapes
	query     string   // base query string without '?'
	headers   []headerPair
	userAgent string
	body      []byte
	hasBody   bool
	cacheBust bool
}

// newRequestBuilder resolves the request shape once per run: method, path
// (Config.Path wins; an empty Path falls back to the target URL's path), base
// query, headers, User-Agent and the optional deterministic body.
func newRequestBuilder(cfg Config, u *url.URL) (*requestBuilder, error) {
	method := strings.ToUpper(strings.TrimSpace(cfg.Method))
	if method == "" {
		method = http.MethodGet
	}
	headers, err := parseHeaders(cfg.Headers)
	if err != nil {
		return nil, err
	}
	for _, hp := range headers {
		if strings.EqualFold(hp.name, "content-length") {
			if n, err := strconv.ParseInt(hp.value, 10, 64); err != nil || n < 0 {
				return nil, fmt.Errorf("invalid Content-Length header value %q", hp.value)
			}
		}
	}
	ua := cfg.UserAgent
	if ua == "" {
		ua = DefaultUserAgent()
	}

	path := cfg.Path
	query := u.RawQuery
	if path == "" {
		if p := u.EscapedPath(); p != "" {
			path = p
		} else {
			path = "/"
		}
	} else {
		path, _, _ = strings.Cut(path, "#")
		if p, q, ok := strings.Cut(path, "?"); ok {
			path = p
			if q != "" {
				if query != "" {
					query = q + "&" + query
				} else {
					query = q
				}
			}
		}
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
	}

	rb := &requestBuilder{
		method:    method,
		base:      &url.URL{Scheme: strings.ToLower(u.Scheme), Host: u.Host},
		path:      path,
		query:     query,
		headers:   headers,
		userAgent: ua,
		cacheBust: cfg.CacheBust,
	}
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		if cfg.BodySize > 0 {
			rb.body = deterministicBody(cfg.BodySize)
			rb.hasBody = true
		}
	}
	// Dry-run one request so a malformed path fails before any traffic starts.
	if _, _, err := rb.newRequest(context.Background()); err != nil {
		return nil, fmt.Errorf("invalid request path %q: %w", path, err)
	}
	return rb, nil
}

// requestURI returns the origin-form target: path plus query, with a fresh
// random _sq parameter appended when cache-busting is enabled.
func (rb *requestBuilder) requestURI() string {
	q := rb.query
	if rb.cacheBust {
		tok := "_sq=" + cacheBustToken()
		if q != "" {
			q += "&" + tok
		} else {
			q = tok
		}
	}
	if q != "" {
		return rb.path + "?" + q
	}
	return rb.path
}

// newRequest builds one request with its own header map (safe for concurrent
// use) and returns it together with an estimate of its on-the-wire size.
func (rb *requestBuilder) newRequest(ctx context.Context) (*http.Request, int64, error) {
	raw := rb.base.Scheme + "://" + rb.base.Host + rb.requestURI()
	var bodyReader io.Reader
	if rb.hasBody {
		bodyReader = bytes.NewReader(rb.body)
	}
	req, err := http.NewRequestWithContext(ctx, rb.method, raw, bodyReader)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", rb.userAgent)
	for _, hp := range rb.headers {
		switch strings.ToLower(hp.name) {
		case "host":
			// net/http sends req.Host as the Host header / :authority.
			req.Host = hp.value
		case "user-agent":
			req.Header.Set("User-Agent", hp.value)
		case "content-length":
			n, _ := strconv.ParseInt(hp.value, 10, 64)
			req.ContentLength = n
		default:
			req.Header.Add(hp.name, hp.value)
		}
	}
	bodyLen := 0
	if rb.hasBody {
		bodyLen = len(rb.body)
	}
	return req, estimateRequestBytes(req, bodyLen), nil
}

// estimateRequestBytes approximates the size of a request on the wire using
// HTTP/1.1 framing (request line, headers, blank line, body). HTTP/2 and
// HTTP/3 compress headers, so there it is an upper-bound estimate.
func estimateRequestBytes(req *http.Request, bodyLen int) int64 {
	n := len(req.Method) + 1 + len(req.URL.RequestURI()) + 1 + len("HTTP/1.1") + 2
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	n += len("Host: ") + len(host) + 2
	for k, vs := range req.Header {
		for _, v := range vs {
			n += len(k) + 2 + len(v) + 2
		}
	}
	if bodyLen > 0 || req.ContentLength > 0 {
		n += len("Content-Length: ") + 20 + 2
	}
	n += 2 + bodyLen
	return int64(n)
}

// roundTripFunc performs one request for worker id. The http1 and http2
// vectors ignore the id; http3 uses it to pin a worker to a QUIC transport.
type roundTripFunc func(worker int, req *http.Request) (*http.Response, error)

// floodHTTP is the shared request loop behind http1, http2 (normal mode),
// http3 and mixed. Each of cfg.Workers goroutines repeatedly waits on the
// limiter, builds a request, counts it as sent at dispatch, waits for the
// full response body and records status, latency and received bytes.
//
// A request aborted by the run context ending is not counted as an error; a
// per-request timeout or transport failure while the run is still active is.
func floodHTTP(ctx context.Context, cfg Config, rb *requestBuilder, col *engine.Collector, lim *engine.Limiter, do roundTripFunc) error {
	workers := effectiveWorkers(cfg)
	timeout := effectiveTimeout(cfg)
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func(worker int) {
			defer wg.Done()
			for {
				if err := lim.Wait(ctx); err != nil {
					return
				}
				if ctx.Err() != nil {
					return
				}
				reqCtx, cancel := context.WithTimeout(ctx, timeout)
				req, size, err := rb.newRequest(reqCtx)
				if err != nil {
					cancel()
					col.AddError()
					continue
				}
				start := time.Now()
				col.AddSent(1, size)
				resp, err := do(worker, req)
				if err != nil {
					cancel()
					if ctx.Err() != nil {
						return
					}
					col.AddError()
					continue
				}
				// Drain to EOF so the connection can be reused, then close.
				n, _ := io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				cancel()
				col.AddResponse(resp.StatusCode, time.Since(start), n)
				if ctx.Err() != nil {
					return
				}
			}
		}(w)
	}
	wg.Wait()
	return nil
}
