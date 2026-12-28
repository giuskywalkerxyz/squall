// Package cli implements the squall command-line interface: vector runs,
// the built-in local lab command, usage/help and the human and JSON reports.
package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/giuskywalkerxyz/squall/internal/attack"
	"github.com/giuskywalkerxyz/squall/internal/version"
)

// Exit codes returned by Main.
const (
	// ExitOK means the command completed, including a run ended by its
	// deadline or by SIGINT/SIGTERM.
	ExitOK = 0
	// ExitError means the run or a runtime step (unknown vector, report
	// file write, vector fatal error) failed.
	ExitError = 1
	// ExitUsage means a usage problem: unknown command or flag, bad flag
	// value, or a non-loopback target without --authorized.
	ExitUsage = 2
)

// vectorDescriptions are the one-line summaries shown by `squall vectors`
// and on per-vector help screens.
var vectorDescriptions = map[string]string{
	"http1": "HTTP/1.1 keep-alive request flood over plaintext or TLS",
	"http2": "HTTP/2 request flood over TLS, optional --rapid-reset (CVE-2023-44487)",
	"http3": "HTTP/3 request flood over QUIC, optional 0-RTT",
	"mixed": "HTTP/1.1 + HTTP/2 + HTTP/3 flood concurrently against one TLS URL",
	"syn":   "raw IPv4 TCP SYN packet flood, optional source-IP spoofing",
	"udp":   "UDP datagram flood with reflection presets and amplification measurement",
}

// isVectorCommand reports whether name can be run as `squall <name>`: one
// of the six built-in vectors or any vector registered with attack.
func isVectorCommand(name string) bool {
	if _, ok := vectorDescriptions[name]; ok {
		return true
	}
	for _, n := range attack.Names() {
		if n == name {
			return true
		}
	}
	return false
}

// Main runs the squall CLI with args (the arguments after the program
// name) and returns the process exit code.
func Main(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stdout)
		return ExitOK
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "help", "-h", "--help", "-help":
		if len(rest) > 0 {
			if isVectorCommand(rest[0]) {
				return cmdRun(rest[0], []string{"--help"}, stdout, stderr)
			}
			if rest[0] == "lab" {
				return cmdLab([]string{"--help"}, stdout, stderr)
			}
		}
		printUsage(stdout)
		return ExitOK
	case "version":
		if len(rest) > 0 {
			fmt.Fprintf(stderr, "squall version: unexpected argument %q\n", rest[0])
			return ExitUsage
		}
		fmt.Fprintf(stdout, "%s %s\n", version.Name, version.Version)
		return ExitOK
	case "vectors":
		if len(rest) > 0 {
			fmt.Fprintf(stderr, "squall vectors: unexpected argument %q\n", rest[0])
			return ExitUsage
		}
		return cmdVectors(stdout)
	case "lab":
		return cmdLab(rest, stdout, stderr)
	}
	if isVectorCommand(cmd) {
		return cmdRun(cmd, rest, stdout, stderr)
	}
	if strings.HasPrefix(cmd, "-") {
		fmt.Fprintf(stderr, "squall: unknown flag %q\nRun 'squall help' for usage.\n", cmd)
		return ExitUsage
	}
	fmt.Fprintf(stderr, "squall: unknown command %q\nRun 'squall help' for usage.\n", cmd)
	return ExitUsage
}

// cmdVectors lists the vectors registered with attack, with a one-line
// description each.
func cmdVectors(stdout io.Writer) int {
	names := attack.Names()
	fmt.Fprintln(stdout, "Vectors:")
	if len(names) == 0 {
		fmt.Fprintln(stdout, "  (none registered)")
		return ExitOK
	}
	width := 0
	for _, n := range names {
		if len(n) > width {
			width = len(n)
		}
	}
	for _, n := range names {
		desc := vectorDescriptions[n]
		if desc == "" {
			desc = "custom vector"
		}
		fmt.Fprintf(stdout, "  %-*s  %s\n", width, n, desc)
	}
	return ExitOK
}

// stringList collects a repeatable string flag such as --header.
type stringList []string

// String renders the collected values for flag.PrintDefaults.
func (s *stringList) String() string { return strings.Join(*s, ", ") }

// Set appends one occurrence of the flag.
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

// parseFlags parses args into fs with a consistent help and error style.
// It returns (code, true) when parsing succeeded and the caller should
// continue. When ok is false, code is the exit status to return: ExitOK
// after help was printed to stdout, ExitUsage after an error was printed
// to stderr.
func parseFlags(fs *flag.FlagSet, args []string, desc string, stdout, stderr io.Writer) (int, bool) {
	fs.SetOutput(io.Discard)
	err := fs.Parse(args)
	switch {
	case err == nil:
		if fs.NArg() > 0 {
			fmt.Fprintf(stderr, "%s: unexpected argument %q\nRun '%s --help' for usage.\n", fs.Name(), fs.Arg(0), fs.Name())
			return ExitUsage, false
		}
		return ExitOK, true
	case errors.Is(err, flag.ErrHelp):
		fmt.Fprintf(stdout, "Usage: %s [flags]\n\n%s\n\nFlags:\n", fs.Name(), desc)
		printFlags(stdout, fs)
		return ExitOK, false
	default:
		fmt.Fprintf(stderr, "%s: %v\nRun '%s --help' for usage.\n", fs.Name(), err, fs.Name())
		return ExitUsage, false
	}
}

// printFlags writes fs's flags in the double-dash style used by the usage
// text, with type hints, aligned descriptions and non-zero defaults.
func printFlags(w io.Writer, fs *flag.FlagSet) {
	const col = 26
	fs.VisitAll(func(f *flag.Flag) {
		if f.Name == "q" { // hidden alias for --quiet
			return
		}
		name, usage := flag.UnquoteUsage(f)
		line := "  --" + f.Name
		if name != "" {
			line += " " + name
		}
		if len(line) < col {
			line += strings.Repeat(" ", col-len(line))
		} else {
			line += "\n" + strings.Repeat(" ", col)
		}
		line += usage
		switch f.DefValue {
		case "", "false", "0", "0s", "[]":
		default:
			line += " (default " + f.DefValue + ")"
		}
		fmt.Fprintln(w, line)
	})
}

// printUsage writes the top-level help screen to w.
func printUsage(w io.Writer) {
	fmt.Fprintf(w, `%s %s — modern authorized-use multi-vector DoS stress tester

USAGE
  squall <vector> [flags]     run a traffic vector
  squall lab [flags]          run the built-in local lab target until Ctrl-C
  squall vectors              list the available vectors
  squall version              print the version
  squall help [command]       show this help (or a command's flags)

VECTORS
  http1   %s
  http2   %s
  http3   %s
  mixed   %s
  syn     %s
  udp     %s

COMMON RUN FLAGS
  --target URL|host:port  target; default https://127.0.0.1:8443 (HTTP vectors),
                          127.0.0.1:8443 (syn), 127.0.0.1:5353 (udp)
  --duration duration     run length (default 10s)
  --timeout duration      per-operation timeout (default 5s)
  --rate int              global cap in units per second, 0 = unlimited (default 0)
  --workers int           concurrent workers/connections (default 50 HTTP, 4 syn/udp)
  --authorized            confirm you own or are authorized to test a non-loopback target
  --quiet, -q             suppress the start banner and live status line
  --json                  print the JSON report to stdout instead of the human table
  --json-out PATH         also write the JSON report to this file

HTTP FLAGS (http1, http2, http3, mixed)
  --insecure              skip TLS certificate verification
  --method string         HTTP method (default "GET")
  --path string           request path (default "/")
  --body-size int         request body bytes (default 0)
  --header "Name: Value"  extra request header (repeatable)
  --cache-bust            append a random query parameter to every request
  --user-agent string     User-Agent header (default "%s/%s")
  --rapid-reset           http2 only: send HEADERS then RST_STREAM (CVE-2023-44487)
  --zero-rtt              http3 only: allow 0-RTT on resumed sessions (default true)

SYN FLAGS (syn)
  --spoof                 randomise the source IP of every SYN (default true)
  --source-ip string      fixed source IP when --spoof=false (default: kernel choice)

UDP FLAGS (udp)
  --preset string         raw | dns | ntp | memcached | cldap | ssdp (default "raw")
  --payload-size int      raw payload bytes (default 512)

LAB FLAGS (squall lab)
  --http1-addr string     plaintext HTTP/1.1 listen address (default "127.0.0.1:8080")
  --tls-addr string       TLS address; HTTP/2 + HTTP/1.1 on TCP and HTTP/3 on UDP (default "127.0.0.1:8443")
  --udp-addr string       UDP echo responder address (default "127.0.0.1:5353")
  --cert-out string       write the lab's self-signed certificate PEM to this file
  --quiet, -q             suppress the listening summary

SAFETY
  Targets other than localhost, 127.0.0.0/8 and ::1 require --authorized.
  Example: squall http3 --target https://example.com --authorized --duration 5s

EXIT CODES
  0  success
  1  run or runtime error
  2  usage error, unknown command or flag, or missing --authorized
`,
		version.Name, version.Version,
		vectorDescriptions["http1"], vectorDescriptions["http2"], vectorDescriptions["http3"],
		vectorDescriptions["mixed"], vectorDescriptions["syn"], vectorDescriptions["udp"],
		version.Name, version.Version)
}
