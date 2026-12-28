package cli

import (
	"fmt"
	"io"
	"os"
	"strings"
)

// squallArt is the "squall" wordmark as a FIGlet "slant" rendering: the
// forward lean reads as a gust of wind. It is printed to stderr at the start
// of every run and lab command and suppressed by --quiet. On a terminal it is
// drawn in the brand accent red; off a terminal it is plain ASCII so piped or
// redirected output stays clean.
const squallArt = "" +
	"                           ____\n" +
	"   _________ ___  ______ _/ / /\n" +
	"  / ___/ __ `/ / / / __ `/ / /\n" +
	" (__  ) /_/ / /_/ / /_/ / / /\n" +
	"/____/\\__, /\\__,_/\\__,_/_/_/\n" +
	"        /_/\n"

// bannerTagline sits under the wordmark, indented to align with it.
const bannerTagline = "   multi-vector DoS stress tester · authorized use only"

// ANSI escapes for the brand palette. accentBold is 24-bit truecolor for the
// brand accent red (#ff4a5f); faint dims the tagline.
const (
	ansiReset      = "\x1b[0m"
	ansiAccentBold = "\x1b[1;38;2;255;74;95m"
	ansiFaint      = "\x1b[2m"
)

// writeBanner prints the squall wordmark to w, coloured only when w is a
// terminal. Callers gate it on !quiet.
func writeBanner(w io.Writer) {
	color := colorEnabled(w)
	var b strings.Builder
	b.WriteByte('\n')
	for _, line := range strings.Split(strings.TrimRight(squallArt, "\n"), "\n") {
		if color {
			b.WriteString(ansiAccentBold)
			b.WriteString(line)
			b.WriteString(ansiReset)
		} else {
			b.WriteString(line)
		}
		b.WriteByte('\n')
	}
	if color {
		b.WriteString(ansiFaint)
		b.WriteString(bannerTagline)
		b.WriteString(ansiReset)
	} else {
		b.WriteString(bannerTagline)
	}
	b.WriteByte('\n')
	fmt.Fprint(w, b.String())
}

// colorEnabled reports whether ANSI colour should be used for w. It is true
// only for a real terminal, and honours the NO_COLOR convention and TERM=dumb.
func colorEnabled(w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	if os.Getenv("TERM") == "dumb" {
		return false
	}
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
