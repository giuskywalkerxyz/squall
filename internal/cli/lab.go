package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/giuskywalkerxyz/squall/internal/lab"
)

// labFlags holds the flags of `squall lab`.
type labFlags struct {
	http1Addr string
	tlsAddr   string
	udpAddr   string
	certOut   string
	quiet     bool
}

// newLabFlagSet registers the flags of `squall lab`.
func newLabFlagSet() (*flag.FlagSet, *labFlags) {
	lf := &labFlags{}
	fs := flag.NewFlagSet("squall lab", flag.ContinueOnError)
	fs.StringVar(&lf.http1Addr, "http1-addr", lab.DefaultHTTP1Addr, "plaintext HTTP/1.1 listen `ADDRESS`")
	fs.StringVar(&lf.tlsAddr, "tls-addr", lab.DefaultTLSAddr, "TLS `ADDRESS`: HTTP/2 + HTTP/1.1 on TCP and HTTP/3 on the same UDP port")
	fs.StringVar(&lf.udpAddr, "udp-addr", lab.DefaultUDPAddr, "UDP echo responder listen `ADDRESS`")
	fs.StringVar(&lf.certOut, "cert-out", "", "write the self-signed certificate PEM to `PATH`")
	fs.BoolVar(&lf.quiet, "quiet", false, "suppress the listening summary")
	fs.BoolVar(&lf.quiet, "q", false, "alias for --quiet")
	return fs, lf
}

// cmdLab implements `squall lab [flags]`: it starts the local lab target,
// blocks until SIGINT/SIGTERM, then shuts the lab down and returns 0.
func cmdLab(args []string, stdout, stderr io.Writer) int {
	fs, lf := newLabFlagSet()
	desc := "Run the built-in local lab target (HTTP/1.1, HTTP/2, HTTP/3 and a UDP echo responder) until Ctrl-C."
	if code, ok := parseFlags(fs, args, desc, stdout, stderr); !ok {
		return code
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runLab(ctx, lf, stdout, stderr)
}

// runLab starts the lab with lf's settings and blocks until ctx is done.
// It is separate from cmdLab so tests can drive it with a plain context.
func runLab(ctx context.Context, lf *labFlags, stdout, stderr io.Writer) int {
	if !lf.quiet {
		writeBanner(stderr)
	}
	srv, err := lab.Start(ctx, lab.Config{
		HTTP1Addr: lf.http1Addr,
		TLSAddr:   lf.tlsAddr,
		UDPAddr:   lf.udpAddr,
		CertOut:   lf.certOut,
		Quiet:     lf.quiet,
		Out:       stdout,
	})
	if err != nil {
		fmt.Fprintf(stderr, "squall lab: %v\n", err)
		return ExitError
	}
	if !lf.quiet {
		fmt.Fprintln(stdout, "press Ctrl-C to stop")
	}
	<-ctx.Done()
	if err := srv.Close(); err != nil {
		fmt.Fprintf(stderr, "squall lab: shutdown: %v\n", err)
		return ExitError
	}
	return ExitOK
}
