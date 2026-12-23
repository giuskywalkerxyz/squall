package cli

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// IsLoopbackHost reports whether host is the literal name "localhost", an
// IPv4 address in 127.0.0.0/8, or the IPv6 loopback ::1. Brackets around an
// IPv6 literal are tolerated. Any other name (including subdomains of
// localhost) is treated as a remote target.
func IsLoopbackHost(host string) bool {
	h := strings.TrimSpace(host)
	if h == "" {
		return false
	}
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// TargetHost extracts the host part of a run target so the safety gate can
// classify it. HTTP vectors take a URL and yield url.Parse(...).Hostname();
// syn and udp take host:port and yield the host from net.SplitHostPort.
func TargetHost(vector, target string) (string, error) {
	if vector == "syn" || vector == "udp" {
		host, port, err := net.SplitHostPort(target)
		if err != nil {
			return "", fmt.Errorf("invalid target %q: expected host:port for %s: %w", target, vector, err)
		}
		if host == "" {
			return "", fmt.Errorf("invalid target %q: missing host", target)
		}
		if p, perr := strconv.Atoi(port); perr != nil || p < 0 || p > 65535 {
			return "", fmt.Errorf("invalid target %q: port %q is not a number between 0 and 65535", target, port)
		}
		return host, nil
	}
	u, err := url.Parse(target)
	if err != nil {
		return "", fmt.Errorf("invalid target URL %q: %w", target, err)
	}
	if u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("invalid target URL %q: expected scheme://host[:port]", target)
	}
	host := u.Hostname()
	if host == "" {
		return "", fmt.Errorf("invalid target URL %q: missing host", target)
	}
	return host, nil
}

// CheckAuthorized is the safety gate: it returns an error when host is not
// loopback and authorized is false. The error text is what the CLI prints
// before exiting with status 2.
func CheckAuthorized(host string, authorized bool) error {
	if authorized || IsLoopbackHost(host) {
		return nil
	}
	return fmt.Errorf("target %s is not loopback; pass --authorized to confirm you own or are authorized to test it", host)
}
