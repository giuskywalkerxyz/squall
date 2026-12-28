package cli

import (
	"fmt"
	"io"
	"os"
	"strings"
)

// squallWordmark is the `squall` wordmark (the same mark as the README banner
// and assets/logo/squall.svg), rendered as a figlet-style "ANSI Shadow" block.
// Printed to stderr at the start of every run and `squall lab`, suppressed by
// --quiet, and skipped entirely when stderr is not a terminal so piped or
// redirected output carries no banner chrome or ANSI escapes.
var squallWordmark = [6]string{
	"███████╗ ██████╗ ██╗   ██╗ █████╗ ██╗     ██╗",
	"██╔════╝██╔═══██╗██║   ██║██╔══██╗██║     ██║",
	"███████╗██║   ██║██║   ██║███████║██║     ██║",
	"╚════██║██║▄▄ ██║██║   ██║██╔══██║██║     ██║",
	"███████║╚██████╔╝╚██████╔╝██║  ██║███████╗███████╗",
	"╚══════╝ ╚══▀▀═╝  ╚═════╝ ╚═╝  ╚═╝╚══════╝╚══════╝",
}

const bannerTagline = "multi-vector DoS stress tester · authorized use only"

// Brand palette (giuskywalkerxyz / giullianoamaral.com) as 24-bit ANSI
// foreground colors. squall owns the warm red / storm lane: the wordmark fades
// from a light coral at the top to the brand accent red at the bottom; the one
// cool accent — the block cursor — ties it to conch's cyan-green lane.
const (
	stormLight = "\x1b[38;2;255;138;151m" // #ff8a97 — light coral (top rows)
	stormDeep  = "\x1b[38;2;255;74;95m"   // #ff4a5f — brand accent red (lower rows, gust)
	bannerHUD  = "\x1b[38;2;143;245;223m" // #8ff5df — cyan-green (the single cool accent)
	bannerMute = "\x1b[38;2;122;146;139m" // muted ink (tagline)
	bannerRst  = "\x1b[0m"
)

// bannerString renders the colored wordmark as one string ending in a blank
// line. The wordmark splits warm (light coral over accent red); the gust `»»»`
// and the cool block cursor frame the tagline.
func bannerString() string {
	var b strings.Builder
	b.WriteByte('\n')
	for i, row := range squallWordmark {
		color := stormLight
		if i >= 3 {
			color = stormDeep
		}
		b.WriteString(color)
		b.WriteString(row)
		b.WriteString(bannerRst)
		b.WriteByte('\n')
	}
	fmt.Fprintf(&b, "%s  »»»  %s%s%s %s█%s\n\n",
		stormDeep, bannerMute, bannerTagline, bannerRst, bannerHUD, bannerRst)
	return b.String()
}

// writeBanner prints the startup banner to w. It writes nothing when w is not a
// terminal (piped, redirected, or a test buffer), so machine consumers never
// see a banner or a stray escape sequence. Callers gate it on !quiet.
func writeBanner(w io.Writer) {
	if !isTerminal(w) {
		return
	}
	fmt.Fprint(w, bannerString())
}

// isTerminal reports whether w is a character device (an interactive terminal).
// Pure stdlib — no dependency — and false for pipes, regular files and buffers.
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}
