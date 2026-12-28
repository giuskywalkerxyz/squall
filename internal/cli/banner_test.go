package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestBannerStringHasWordmarkTaglineAndColors(t *testing.T) {
	s := bannerString()
	for _, row := range squallWordmark {
		if !strings.Contains(s, row) {
			t.Errorf("banner missing wordmark row: %q", row)
		}
	}
	if !strings.Contains(s, bannerTagline) {
		t.Error("banner missing the tagline")
	}
	// Storm red fade (both shades) plus the single cyan-green cursor accent.
	if !strings.Contains(s, stormLight) || !strings.Contains(s, stormDeep) {
		t.Error("banner missing the storm red fade")
	}
	if !strings.Contains(s, bannerHUD) {
		t.Error("banner missing the cyan-green cursor accent")
	}
	// No dangling color: ends on a reset and a blank line.
	if !strings.HasSuffix(s, bannerRst+"\n\n") {
		t.Errorf("banner should end with a reset + blank line, got tail %q", s[max(0, len(s)-8):])
	}
}

// A non-terminal writer (pipe, file, test buffer) gets nothing: no banner, no
// stray ANSI escapes in redirected output.
func TestWriteBannerSkipsNonTerminal(t *testing.T) {
	var buf bytes.Buffer
	writeBanner(&buf)
	if buf.Len() != 0 {
		t.Errorf("writeBanner wrote %q to a non-terminal writer, want nothing", buf.String())
	}
}

func TestIsTerminalFalseForBuffer(t *testing.T) {
	var buf bytes.Buffer
	if isTerminal(&buf) {
		t.Error("isTerminal(*bytes.Buffer) = true, want false")
	}
}
